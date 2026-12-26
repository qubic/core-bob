#include "QubicSubscriptionManager.h"
#include "QubicRpcMapper.h"
#include "ApiHelpers.h"
#include "spdlogDriver/Logger.h"
#include "GlobalVar.h"
#include "shim.h"
#include "K12AndKeyUtil.h"
#include "database/db.h"
#include "defines.h"
#include "drogon/drogon.h"
#include <sstream>
#include <iomanip>
#include <cstring>
#include <thread>
#include <chrono>
#include <algorithm>

QubicSubscriptionManager& QubicSubscriptionManager::instance() {
    static QubicSubscriptionManager instance;
    return instance;
}

void QubicSubscriptionManager::shutdown() {
    Logger::get()->debug("QubicSubscriptionManager: signaling shutdown");
    stopFlag_.store(true);
    stopWorker();

    // Wait for all catch-up threads to finish (max 5 seconds)
    int waitCount = 0;
    while (activeCatchUpThreads_.load() > 0 && waitCount < 50) {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        waitCount++;
    }

    if (activeCatchUpThreads_.load() > 0) {
        Logger::get()->warn("QubicSubscriptionManager: {} catch-up threads still running after timeout",
                           activeCatchUpThreads_.load());
    } else {
        Logger::get()->debug("QubicSubscriptionManager: all catch-up threads stopped");
    }

    // Clear all subscriptions
    {
        std::unique_lock lock(mutex_);
        subscriptions_.clear();
        clientSubscriptions_.clear();
    }
}

void QubicSubscriptionManager::addClient(const drogon::WebSocketConnectionPtr& conn) {
    std::unique_lock lock(mutex_);
    clientSubscriptions_[conn] = {};
}

void QubicSubscriptionManager::removeClient(const drogon::WebSocketConnectionPtr& conn) {
    std::unique_lock lock(mutex_);

    // Remove all subscriptions for this client
    auto it = clientSubscriptions_.find(conn);
    if (it != clientSubscriptions_.end()) {
        for (const auto& subId : it->second) {
            subscriptions_.erase(subId);
        }
        clientSubscriptions_.erase(it);
    }
}

std::string QubicSubscriptionManager::generateSubscriptionId() {
    uint64_t id = subscriptionCounter_.fetch_add(1);
    std::stringstream ss;
    ss << "qubic_sub_" << std::hex << id;
    return ss.str();
}

std::string QubicSubscriptionManager::subscribe(
    const drogon::WebSocketConnectionPtr& conn,
    QubicSubscriptionType type,
    const LogFilter& filter)
{
    std::unique_lock lock(mutex_);

    // Check if client is registered
    auto clientIt = clientSubscriptions_.find(conn);
    if (clientIt == clientSubscriptions_.end()) {
        return "";
    }

    // Check subscription limit
    if (static_cast<int>(clientIt->second.size()) >= MAX_SUBSCRIPTIONS_PER_CLIENT) {
        return "";
    }

    // Generate subscription ID
    std::string subId = generateSubscriptionId();

    // Create subscription
    QubicSubscription sub;
    sub.id = subId;
    sub.type = type;
    sub.filter = filter;
    sub.conn = conn;

    // If startLogId is specified, mark catch-up in progress
    if (filter.startLogId.has_value()) {
        sub.catchUpInProgress = true;
        sub.catchUpEpoch = filter.startEpoch.value_or(gCurrentProcessingEpoch.load());
        sub.lastLogId = -1;  // Will be set by catch-up thread when queuing starts
    }

    // Store subscription
    subscriptions_[subId] = sub;
    clientIt->second.insert(subId);

    Logger::get()->debug("Qubic subscription created: {} type={} catchUp={}",
                        subId, static_cast<int>(type), sub.catchUpInProgress);

    return subId;
}

bool QubicSubscriptionManager::unsubscribe(
    const drogon::WebSocketConnectionPtr& conn,
    const std::string& subscriptionId)
{
    std::unique_lock lock(mutex_);

    // Find subscription
    auto subIt = subscriptions_.find(subscriptionId);
    if (subIt == subscriptions_.end()) {
        return false;
    }

    // Verify ownership
    if (subIt->second.conn != conn) {
        return false;
    }

    // Remove from client's subscription set
    auto clientIt = clientSubscriptions_.find(conn);
    if (clientIt != clientSubscriptions_.end()) {
        clientIt->second.erase(subscriptionId);
    }

    // Remove subscription
    subscriptions_.erase(subIt);

    Logger::get()->debug("Qubic subscription removed: {}", subscriptionId);

    return true;
}

size_t QubicSubscriptionManager::getClientCount() const {
    std::shared_lock lock(mutex_);
    return clientSubscriptions_.size();
}

void QubicSubscriptionManager::onNewTick(uint32_t tick, const TickData& td) {
    std::vector<std::pair<drogon::WebSocketConnectionPtr, std::pair<std::string, Json::Value>>> pendingSends;

    {
        std::shared_lock lock(mutex_);

        if (subscriptions_.empty()) return;

        // Build tick notification in Qubic format
        std::vector<m256i> txDigests;
        for (int i = 0; i < NUMBER_OF_TRANSACTIONS_PER_TICK; ++i) {
            if (td.transactionDigests[i] != m256i::zero()) {
                txDigests.push_back(td.transactionDigests[i]);
            }
        }

        Json::Value tickData = QubicRpc::tickDataToQubicTick(tick, td, txDigests, false);

        // Find all newTicks subscriptions
        for (const auto& [subId, sub] : subscriptions_) {
            if (sub.type == QubicSubscriptionType::NewTicks) {
                pendingSends.emplace_back(sub.conn, std::make_pair(subId, tickData));
            }
        }
    }

    // Send asynchronously
    if (!pendingSends.empty()) {
        auto loop = drogon::app().getIOLoop(0);
        if (loop) {
            loop->queueInLoop([this, sends = std::move(pendingSends)]() {
                for (const auto& [conn, subIdAndResult] : sends) {
                    if (conn->connected()) {
                        sendSubscriptionMessage(conn, subIdAndResult.first, subIdAndResult.second);
                    }
                }
            });
        }
    }
}

void QubicSubscriptionManager::onNewLogs(uint32_t tick, const std::vector<LogEvent>& logs,
                                          const TickData& td) {
    if (logs.empty()) return;

    std::vector<std::pair<drogon::WebSocketConnectionPtr, std::pair<std::string, Json::Value>>> pendingSends;
    std::vector<std::tuple<std::string, LogEvent, std::string, std::string>> pendingQueues;

    {
        std::shared_lock lock(mutex_);

        if (subscriptions_.empty()) return;

        // Get log ranges for transaction index lookup
        LogRangesPerTxInTick lr{-1};
        db_try_get_log_ranges(tick, lr);

        for (const auto& log : logs) {
            // Find transaction index
            int txIndex = 0;
            uint64_t logId = log.getLogId();
            for (int i = 0; i < LOG_TX_PER_TICK; ++i) {
                if (lr.fromLogId[i] >= 0 && lr.length[i] > 0) {
                    if (static_cast<int64_t>(logId) >= lr.fromLogId[i] &&
                        static_cast<int64_t>(logId) < lr.fromLogId[i] + lr.length[i]) {
                        txIndex = i;
                        break;
                    }
                }
            }

            // Convert to log format
            Json::Value qubicLog = const_cast<LogEvent&>(log).parseToJsonValueWithExtraData(td, txIndex);

            // Get source/destination identities for filtering (from body.from/to)
            std::string sourceIdentity;
            std::string destIdentity;
            if (qubicLog.isMember("body") && qubicLog["body"].isObject()) {
                const auto& body = qubicLog["body"];
                if (body.isMember("from")) {
                    sourceIdentity = body["from"].asString();
                }
                if (body.isMember("to")) {
                    destIdentity = body["to"].asString();
                }
                // Also check sourcePublicKey/destinationPublicKey for asset transfers
                if (body.isMember("sourcePublicKey")) {
                    sourceIdentity = body["sourcePublicKey"].asString();
                }
                if (body.isMember("destinationPublicKey")) {
                    destIdentity = body["destinationPublicKey"].asString();
                }
            }

            // Check all log and transfer subscriptions
            for (const auto& [subId, sub] : subscriptions_) {
                if (sub.type == QubicSubscriptionType::Logs ||
                    sub.type == QubicSubscriptionType::Transfers) {
                    if (matchesFilter(log, sub.filter, sourceIdentity, destIdentity)) {
                        // Check if catch-up is in progress and we're in queue mode
                        if (sub.catchUpInProgress && sub.lastLogId >= 0) {
                            // Queue for later delivery
                            pendingQueues.emplace_back(subId, log, sourceIdentity, destIdentity);
                        } else if (!sub.catchUpInProgress) {
                            // Send immediately (no catch-up or catch-up complete)
                            pendingSends.emplace_back(sub.conn, std::make_pair(subId, qubicLog));
                        }
                        // If catchUpInProgress but lastLogId < 0, we're not yet in queue mode
                        // (still too far behind), so we skip this log
                    }
                }
            }
        }
    }

    // Queue logs for catch-up subscriptions (needs unique_lock)
    if (!pendingQueues.empty()) {
        std::unique_lock lock(mutex_);
        for (const auto& [subId, log, srcId, dstId] : pendingQueues) {
            auto it = subscriptions_.find(subId);
            if (it != subscriptions_.end() && it->second.catchUpInProgress && it->second.lastLogId >= 0) {
                PendingLogEvent pending;
                pending.log = log;
                pending.sourceIdentity = srcId;
                pending.destIdentity = dstId;
                it->second.pendingLogs.push_back(pending);
            }
        }
    }

    // Send asynchronously
    if (!pendingSends.empty()) {
        auto loop = drogon::app().getIOLoop(0);
        if (loop) {
            loop->queueInLoop([this, sends = std::move(pendingSends)]() {
                for (const auto& [conn, subIdAndResult] : sends) {
                    if (conn->connected()) {
                        sendSubscriptionMessage(conn, subIdAndResult.first, subIdAndResult.second);
                    }
                }
            });
        }
    }
}

bool QubicSubscriptionManager::matchesFilter(
    const LogEvent& log,
    const LogFilter& filter,
    const std::string& sourceIdentity,
    const std::string& destIdentity)
{
    // Check log type filter
    if (!filter.logTypes.empty()) {
        bool match = false;
        for (uint32_t lt : filter.logTypes) {
            if (log.getType() == lt) {
                match = true;
                break;
            }
        }
        if (!match) return false;
    }

    // Check identity filter.
    // identities is an unordered_set, so each check is O(1) regardless of how
    // many identities are watched. This matters because this matcher runs for
    // every log event against every subscription: a linear scan here made the
    // dispatch cost O(transfers x identities), which becomes a hotspot as the
    // watched set grows (tens of thousands of deposit addresses, peak tx load).
    if (!filter.identities.empty()) {
        if (filter.identities.count(sourceIdentity) == 0 &&
            filter.identities.count(destIdentity) == 0) {
            return false;
        }
    }

    return true;
}

void QubicSubscriptionManager::sendSubscriptionMessage(
    const drogon::WebSocketConnectionPtr& conn,
    const std::string& subscriptionId,
    const Json::Value& result)
{
    Json::Value msg(Json::objectValue);
    msg["jsonrpc"] = "2.0";
    msg["method"] = "qubic_subscription";
    msg["params"]["subscription"] = subscriptionId;
    msg["params"]["result"] = result;

    Json::FastWriter writer;
    try {
        conn->send(writer.write(msg));
    } catch (const std::exception& e) {
        Logger::get()->warn("Failed to send Qubic subscription message: {}", e.what());
    }
}

void QubicSubscriptionManager::sendSubscriptionMessageRaw(
    const drogon::WebSocketConnectionPtr& conn,
    const std::string& subscriptionId,
    const std::string& resultJson)
{
    // Build JSON-RPC message with pre-formatted result to preserve field order
    std::string msg = "{\"jsonrpc\":\"2.0\",\"method\":\"qubic_subscription\",\"params\":{\"subscription\":\"" +
                      subscriptionId + "\",\"result\":" + resultJson + "}}";
    try {
        conn->send(msg);
    } catch (const std::exception& e) {
        Logger::get()->warn("Failed to send Qubic subscription message: {}", e.what());
    }
}

void QubicSubscriptionManager::sendCatchUpProgress(
    const drogon::WebSocketConnectionPtr& conn,
    const std::string& subscriptionId,
    int64_t current, int64_t total, int64_t matched,
    uint16_t epoch, int64_t position)
{
    Json::Value result(Json::objectValue);
    result["catchUpProgress"] = true;
    result["current"] = static_cast<Json::Int64>(current);
    result["total"] = static_cast<Json::Int64>(total);
    result["matched"] = static_cast<Json::Int64>(matched);
    result["epoch"] = epoch;
    result["position"] = static_cast<Json::Int64>(position);
    if (total > 0) {
        result["percent"] = static_cast<int>((current * 100) / total);
    }
    sendSubscriptionMessage(conn, subscriptionId, result);
}

void QubicSubscriptionManager::sendEpochBoundary(
    const drogon::WebSocketConnectionPtr& conn,
    const std::string& subscriptionId,
    uint16_t fromEpoch, uint16_t toEpoch,
    uint32_t lastEpochEndTick, uint32_t newEpochInitTick,
    int64_t skippedTicks)
{
    Json::Value result(Json::objectValue);
    result["type"] = "epochBoundary";
    result["fromEpoch"] = fromEpoch;
    result["toEpoch"] = toEpoch;
    result["lastEpochEndTick"] = lastEpochEndTick;
    result["newEpochInitTick"] = newEpochInitTick;
    result["skippedTicks"] = static_cast<Json::Int64>(skippedTicks);
    sendSubscriptionMessage(conn, subscriptionId, result);
}

void QubicSubscriptionManager::sendCatchUpComplete(
    const drogon::WebSocketConnectionPtr& conn,
    const std::string& subscriptionId,
    int64_t totalProcessed, int64_t totalMatched,
    uint16_t epoch, int64_t lastPosition)
{
    Json::Value result(Json::objectValue);
    result["catchUpComplete"] = true;
    result["totalProcessed"] = static_cast<Json::Int64>(totalProcessed);
    result["totalMatched"] = static_cast<Json::Int64>(totalMatched);
    result["epoch"] = epoch;
    result["lastPosition"] = static_cast<Json::Int64>(lastPosition);
    sendSubscriptionMessage(conn, subscriptionId, result);
}

std::string QubicSubscriptionManager::subscribeTickStream(
    const drogon::WebSocketConnectionPtr& conn,
    const TickStreamFilter& filter,
    uint32_t startTick)
{
    std::unique_lock lock(mutex_);

    // Check if client is registered
    auto clientIt = clientSubscriptions_.find(conn);
    if (clientIt == clientSubscriptions_.end()) {
        return "";
    }

    // Check subscription limit
    if (static_cast<int>(clientIt->second.size()) >= MAX_SUBSCRIPTIONS_PER_CLIENT) {
        return "";
    }

    // Generate subscription ID
    std::string subId = generateSubscriptionId();

    // Create subscription
    QubicSubscription sub;
    sub.id = subId;
    sub.type = QubicSubscriptionType::TickStream;
    sub.tickStreamFilter = filter;
    sub.conn = conn;
    sub.lastTick = startTick > 0 ? startTick - 1 : 0;
    sub.catchUpInProgress = startTick > 0;

    // Store subscription
    subscriptions_[subId] = sub;
    clientIt->second.insert(subId);

    Logger::get()->info("TickStream subscription created: {} startTick={} lastTick={} catchUpInProgress={} txFilters={} logFilters={}",
                       subId, startTick, sub.lastTick, sub.catchUpInProgress,
                       filter.txFilters.size(), filter.logFilters.size());

    return subId;
}

bool QubicSubscriptionManager::matchesTxFilter(
    const std::string& from,
    const std::string& to,
    int64_t amount,
    uint16_t inputType,
    const TxFilter& filter) const
{
    // Check from identity
    if (!filter.from.empty() && filter.from != from) {
        return false;
    }

    // Check to identity
    if (!filter.to.empty() && filter.to != to) {
        return false;
    }

    // Check minimum amount
    if (filter.minAmount > 0 && amount < filter.minAmount) {
        return false;
    }

    // Check input type (-1 means any)
    if (filter.inputType >= 0 && filter.inputType != static_cast<int16_t>(inputType)) {
        return false;
    }

    return true;
}

bool QubicSubscriptionManager::matchesLogFilter(
    const LogEvent& log,
    const LogStreamFilter& filter) const
{
    uint32_t logType = log.getType();

    // For contract messages, extract scIndex and logType from body
    uint32_t scIndex = 0;
    uint32_t actualLogType = logType;

    if (logType >= CONTRACT_ERROR_MESSAGE && logType <= CONTRACT_DEBUG_MESSAGE) {
        const uint8_t* ptr = log.getLogBodyPtr();
        int bodySize = log.getLogSize();
        if (bodySize >= 8) {
            memcpy(&scIndex, ptr, 4);
            memcpy(&actualLogType, ptr + 4, 4);
        }
    }

    // Check smart contract index
    if (filter.scIndex != scIndex) {
        return false;
    }

    // Check log type
    if (filter.logType != actualLogType) {
        return false;
    }

    // Check transfer minimum amount (for QU_TRANSFER logs, type 0)
    if (filter.transferMinAmount > 0 && actualLogType == QU_TRANSFER && scIndex == 0
        && log.getLogSize() >= sizeof(QuTransfer)) {
        const QuTransfer* t = const_cast<LogEvent&>(log).getStruct<QuTransfer>();
        if (t && t->amount < filter.transferMinAmount) {
            return false;
        }
    }

    return true;
}

bool QubicSubscriptionManager::matchesAnyTxFilter(
    const std::string& from,
    const std::string& to,
    int64_t amount,
    uint16_t inputType,
    const TickStreamFilter& sub) const
{
    // Exclude all transactions if requested
    if (sub.excludeTxs) {
        return false;
    }

    // Empty filter list means match all
    if (sub.txFilters.empty()) {
        return true;
    }

    for (const auto& filter : sub.txFilters) {
        if (matchesTxFilter(from, to, amount, inputType, filter)) {
            return true;
        }
    }
    return false;
}

bool QubicSubscriptionManager::matchesAnyLogFilter(
    const LogEvent& log,
    const TickStreamFilter& sub) const
{
    // Exclude all logs if requested
    if (sub.excludeLogs) {
        return false;
    }

    // Empty filter list means match all
    if (sub.logFilters.empty()) {
        return true;
    }

    for (const auto& filter : sub.logFilters) {
        if (matchesLogFilter(log, filter)) {
            return true;
        }
    }
    return false;
}

std::string QubicSubscriptionManager::buildTickStreamJsonString(
    uint32_t tick,
    uint16_t epoch,
    bool isCatchUp,
    const TickData& td,
    const std::vector<StreamTx>& matchedTxs,
    const std::vector<std::pair<LogEvent, int>>& matchedLogs,
    size_t totalTxs,
    size_t totalLogs,
    bool includeInputData,
    const std::vector<TickVote>& archivedVotes) const
{
    bool hasNoTickData = (td.epoch == 0);
    bool isSkipped = QubicRpc::isTickSkipped(td, totalTxs > 0);

    // Apply epoch fallback: if tick data epoch is 0 but tick is in current epoch range, use current epoch
    uint16_t effectiveEpoch = epoch;
    if (effectiveEpoch == 0 && tick >= gInitialTick.load()) {
        effectiveEpoch = gCurrentProcessingEpoch.load();
    }

    // computorIndex can always be calculated from tick number
    uint16_t computorIndex = (td.computorIndex > 0) ? td.computorIndex : (tick % NUMBER_OF_COMPUTORS);

    // Format timestamp from TickData fields
    std::tm timeinfo = {};
    timeinfo.tm_year = static_cast<int>(td.year) + 2000 - 1900;
    timeinfo.tm_mon = td.month - 1;
    timeinfo.tm_mday = td.day;
    timeinfo.tm_hour = td.hour;
    timeinfo.tm_min = td.minute;
    timeinfo.tm_sec = td.second;
    char timeBuf[32];
    strftime(timeBuf, sizeof(timeBuf), "%Y-%m-%dT%H:%M:%SZ", &timeinfo);

    // Build transactions array
    Json::Value txArray(Json::arrayValue);
    for (const auto& tx : matchedTxs) {
        Json::Value txJson(Json::objectValue);
        txJson["hash"] = tx.hash;
        txJson["from"] = tx.from;
        txJson["to"] = tx.to;
        txJson["amount"] = static_cast<Json::Int64>(tx.amount);
        txJson["inputType"] = tx.inputType;
        txJson["inputSize"] = tx.inputSize;
        if (tx.pending) {
            txJson["executed"] = Json::Value::null;
            txJson["status"] = "pending";
        } else {
            txJson["executed"] = tx.executed;
            txJson["status"] = tx.executed ? "success" : "failed";
        }
        txJson["logIdFrom"] = static_cast<Json::Int64>(tx.logIdFrom);
        txJson["logIdLength"] = static_cast<Json::Int64>(tx.logIdLength);

        if (includeInputData && !tx.inputData.empty()) {
            std::stringstream ss;
            ss << "0x";
            for (uint8_t b : tx.inputData) {
                ss << std::hex << std::setfill('0') << std::setw(2) << static_cast<int>(b);
            }
            txJson["inputData"] = ss.str();
        }

        if (!tx.signature.empty()) {
            txJson["signature"] = tx.signature;
        }

        txArray.append(txJson);
    }

    // Build logs array using the same format as qubic_getTransfers
    // Without tick data the time comes from the votes; look it up once, not per log.
    std::optional<uint64_t> quorumTime;
    if (td.tick != tick && !matchedLogs.empty()) {
        quorumTime = archivedVotes.empty() ? db_get_quorum_unixtime_from_votes(tick)
                                           : db_get_quorum_unixtime_from_votes(archivedVotes);
    }
    Json::Value logArray(Json::arrayValue);
    for (const auto& [log, txIndex] : matchedLogs) {
        Json::Value logJson = log.parseToJsonValueWithExtraData(td, txIndex,
            log.getTick() == tick ? quorumTime : std::nullopt);
        logArray.append(logJson);
    }

    // Build JSON string with controlled order
    Json::FastWriter writer;
    std::string txArrayStr = writer.write(txArray);
    std::string logArrayStr = writer.write(logArray);
    // Remove trailing newlines from FastWriter
    if (!txArrayStr.empty() && txArrayStr.back() == '\n') txArrayStr.pop_back();
    if (!logArrayStr.empty() && logArrayStr.back() == '\n') logArrayStr.pop_back();

    std::stringstream ss;
    ss << "{\"epoch\":" << effectiveEpoch
       << ",\"tick\":" << tick
       << ",\"computorIndex\":" << computorIndex
       << ",\"hasNoTickData\":" << (hasNoTickData ? "true" : "false")
       << ",\"isSkipped\":" << (isSkipped ? "true" : "false")
       << ",\"isCatchUp\":" << (isCatchUp ? "true" : "false")
       << ",\"timestamp\":\"" << timeBuf << "\""
       << ",\"totalLogs\":" << totalLogs
       << ",\"filteredLogs\":" << matchedLogs.size()
       << ",\"totalTxs\":" << totalTxs
       << ",\"filteredTxs\":" << matchedTxs.size()
       << ",\"transactions\":" << txArrayStr
       << ",\"logs\":" << logArrayStr
       << "}";

    return ss.str();
}

void QubicSubscriptionManager::startWorker() {
    if (workerRunning_.exchange(true)) return;  // already running
    workerThread_ = std::thread([this]() { verifiedTickWorker(); });
}

void QubicSubscriptionManager::stopWorker() {
    workerRunning_.store(false);
    queueCv_.notify_all();
    if (workerThread_.joinable()) workerThread_.join();
}

void QubicSubscriptionManager::verifiedTickWorker() {
    Logger::get()->info("verifiedTickWorker: started");
    while (workerRunning_.load()) {
        QueuedVerifiedTick item;
        {
            std::unique_lock lock(queueMutex_);
            queueCv_.wait(lock, [this]() {
                return !verifiedTickQueue_.empty() || !workerRunning_.load();
            });
            if (!workerRunning_.load() && verifiedTickQueue_.empty()) break;
            if (verifiedTickQueue_.empty()) continue;
            item = std::move(verifiedTickQueue_.front());
            verifiedTickQueue_.pop_front();
        }
        try {
            processVerifiedTick(item.tick, item.epoch, item.logs, item.td);
        } catch (const std::exception& e) {
            Logger::get()->error("verifiedTickWorker: error processing tick {}: {}", item.tick, e.what());
        } catch (...) {
            Logger::get()->error("verifiedTickWorker: unknown error processing tick {}", item.tick);
        }
    }
    Logger::get()->info("verifiedTickWorker: stopped");
    workerRunning_.store(false);
}

void QubicSubscriptionManager::onVerifiedTick(
    uint32_t tick,
    uint16_t epoch,
    const std::vector<LogEvent>& logs,
    const TickData& td)
{
    // Start or restart the worker thread if not running
    if (!workerRunning_.load()) {
        // Join previous thread if it died
        if (workerThread_.joinable()) workerThread_.join();
        startWorker();
    }

    // Queue the tick data — the worker thread does the heavy lifting
    {
        std::lock_guard lock(queueMutex_);
        // Cap queue size to prevent unbounded memory growth if worker falls behind
        if (verifiedTickQueue_.size() >= 1000) {
            Logger::get()->warn("verifiedTickWorker: queue full (1000), dropping oldest tick {}",
                               verifiedTickQueue_.front().tick);
            verifiedTickQueue_.pop_front();
        }
        verifiedTickQueue_.push_back({tick, epoch, logs, td});
    }
    queueCv_.notify_one();
}

void QubicSubscriptionManager::processVerifiedTick(
    uint32_t tick,
    uint16_t epoch,
    const std::vector<LogEvent>& logs,
    const TickData& td)
{
    // Use string pairs for ordered JSON output
    std::vector<std::pair<drogon::WebSocketConnectionPtr, std::pair<std::string, std::string>>> pendingSends;

    {
        std::shared_lock lock(mutex_);

        if (subscriptions_.empty()) {
            return;
        }

        // Count TickStream subscriptions for debugging
        int tickStreamCount = 0;
        for (const auto& [subId, sub] : subscriptions_) {
            if (sub.type == QubicSubscriptionType::TickStream) {
                tickStreamCount++;
            }
        }
        if (tickStreamCount > 0) {
            Logger::get()->debug("onVerifiedTick: tick={} epoch={} logs={} tickStreamSubs={}",
                               tick, epoch, logs.size(), tickStreamCount);
        }

        // Get log ranges for transaction index lookup
        LogRangesPerTxInTick lr{-1};
        bool logRangesAvailable = db_try_get_log_ranges(tick, lr);

        // Build list of all transactions in this tick
        std::vector<StreamTx> allTxs;
        for (int i = 0; i < NUMBER_OF_TRANSACTIONS_PER_TICK; ++i) {
            if (td.transactionDigests[i] == m256i::zero()) continue;

            std::string txHash = td.transactionDigests[i].toQubicHash();
            std::vector<uint8_t> txData;
            if (!db_try_get_transaction(txHash, txData)) continue;

            Transaction* tx = reinterpret_cast<Transaction*>(txData.data());
            if (!tx) continue;

            StreamTx stx;
            stx.hash = txHash;
            stx.from = getIdentity(tx->sourcePublicKey, false);
            stx.to = getIdentity(tx->destinationPublicKey, false);
            stx.amount = tx->amount;
            stx.inputType = tx->inputType;
            stx.inputSize = tx->inputSize;

            // Copy input data if present
            if (tx->inputSize > 0 && txData.size() >= sizeof(Transaction) + tx->inputSize) {
                const uint8_t* inputPtr = txData.data() + sizeof(Transaction);
                stx.inputData.assign(inputPtr, inputPtr + tx->inputSize);
            }

            // Copy transaction signature
            if (txData.size() >= sizeof(Transaction) + tx->inputSize + SIGNATURE_SIZE) {
                const uint8_t* sigPtr = txData.data() + sizeof(Transaction) + tx->inputSize;
                stx.signature = QubicRpc::bytesToHex(sigPtr, SIGNATURE_SIZE);
            }

            // Compute execution status directly from the tick's log range and
            // already-loaded logs. Same rules as ApiHelpers::computeTxExecutionDetails
            // so the streamed status matches what receipt/info endpoints return.
            // If log ranges aren't available yet, report as pending so clients
            // can distinguish from a genuinely failed tx.
            if (!logRangesAvailable) {
                stx.pending = true;
                stx.executed = false;
                stx.logIdFrom = -1;
                stx.logIdLength = 0;
            } else if (lr.length[i] > 0 && lr.fromLogId[i] >= 0) {
                stx.executed = ApiHelpers::isTxExecuted(*tx, lr.fromLogId[i], lr.length[i], logs);
                stx.logIdFrom = lr.fromLogId[i];
                stx.logIdLength = lr.length[i];
            } else {
                stx.executed = false;
                stx.logIdFrom = -1;
                stx.logIdLength = 0;
            }

            allTxs.push_back(std::move(stx));
        }

        size_t totalTxs = allTxs.size();

        // Find all TickStream subscriptions
        for (auto& [subId, sub] : subscriptions_) {
            if (sub.type != QubicSubscriptionType::TickStream) continue;

            // If catch-up is in progress, queue this tick for later delivery
            if (sub.catchUpInProgress) {
                Logger::get()->debug("TickStream {} queuing tick {} during catch-up", subId, tick);
                PendingTickData pending;
                pending.tick = tick;
                pending.epoch = epoch;
                pending.td = td;
                pending.logs = logs;
                sub.pendingTicks.push_back(std::move(pending));
                continue;
            }

            // Skip if we've already sent this tick
            if (tick <= sub.lastTick) {
                Logger::get()->debug("TickStream {} skipped tick {}: already sent (lastTick={})", subId, tick, sub.lastTick);
                continue;
            }

            // Filter transactions for this subscription
            std::vector<StreamTx> matchedTxs;
            for (const auto& stx : allTxs) {
                if (matchesAnyTxFilter(stx.from, stx.to, stx.amount, stx.inputType, sub.tickStreamFilter)) {
                    matchedTxs.push_back(stx);
                }
            }

            // Collect matching logs
            std::vector<std::pair<LogEvent, int>> matchedLogs;
            size_t totalLogs = logs.size();

            for (const auto& log : logs) {
                if (matchesAnyLogFilter(log, sub.tickStreamFilter)) {
                    // Find transaction index for this log
                    int txIndex = 0;
                    uint64_t logId = log.getLogId();
                    for (int i = 0; i < LOG_TX_PER_TICK; ++i) {
                        if (lr.fromLogId[i] >= 0 && lr.length[i] > 0) {
                            if (static_cast<int64_t>(logId) >= lr.fromLogId[i] &&
                                static_cast<int64_t>(logId) < lr.fromLogId[i] + lr.length[i]) {
                                txIndex = i;
                                break;
                            }
                        }
                    }
                    matchedLogs.emplace_back(log, txIndex);
                }
            }

            // Check if we should skip this tick
            bool hasMatches = !matchedTxs.empty() || !matchedLogs.empty();
            bool isHeartbeatTick = (tick % 120 == 0);

            if (sub.tickStreamFilter.skipEmptyTicks && !hasMatches && !isHeartbeatTick) {
                // Update lastTick even when skipping
                sub.lastTick = tick;
                continue;
            }

            // Build JSON string with controlled field order
            std::string tickJsonStr = buildTickStreamJsonString(
                tick, epoch, false, td,
                matchedTxs, matchedLogs,
                totalTxs, totalLogs,
                sub.tickStreamFilter.includeInputData);

            Logger::get()->debug("TickStream sending tick {} to sub {} (txs={}, logs={})",
                               tick, subId, matchedTxs.size(), matchedLogs.size());
            pendingSends.emplace_back(sub.conn, std::make_pair(subId, tickJsonStr));
        }
    }

    // Update lastTick for sent subscriptions (need unique lock)
    if (!pendingSends.empty()) {
        std::unique_lock lock(mutex_);
        for (const auto& [conn, subIdAndResult] : pendingSends) {
            auto it = subscriptions_.find(subIdAndResult.first);
            if (it != subscriptions_.end()) {
                it->second.lastTick = tick;
            }
        }
    }

    // Send asynchronously
    if (!pendingSends.empty()) {
        auto loop = drogon::app().getIOLoop(0);
        if (loop) {
            loop->queueInLoop([this, sends = std::move(pendingSends)]() {
                for (const auto& [conn, subIdAndResult] : sends) {
                    if (conn->connected()) {
                        sendSubscriptionMessageRaw(conn, subIdAndResult.first, subIdAndResult.second);
                    }
                }
            });
        }
    }
}

void QubicSubscriptionManager::clearCatchUpFlag(const std::string& subId) {
    std::unique_lock lock(mutex_);
    auto it = subscriptions_.find(subId);
    if (it != subscriptions_.end()) {
        it->second.catchUpInProgress = false;
        Logger::get()->info("TickStream {} catch-up flag cleared (startTick at or beyond verification cursor)", subId);
    }
}

void QubicSubscriptionManager::performCatchUp(
    const drogon::WebSocketConnectionPtr& conn,
    const std::string& subId,
    uint32_t fromTick,
    uint32_t toTick)
{
    // Run catch-up in a separate thread to avoid blocking
    activeCatchUpThreads_.fetch_add(1);
    std::thread([this, conn, subId, fromTick, toTick]() {
        // RAII guard to decrement thread count on exit
        struct ThreadGuard {
            std::atomic<int>& counter;
            ~ThreadGuard() { counter.fetch_sub(1); }
        } guard{activeCatchUpThreads_};

        // Detached thread: drogon does not catch here, so an uncaught exception
        // would terminate the whole process. Guard the entire body.
        try {
        Logger::get()->info("Starting TickStream catch-up {} from {} to {}", subId, fromTick, toTick);

        int64_t totalTicks = static_cast<int64_t>(toTick) - fromTick + 1;
        int64_t processedTicks = 0;
        int64_t matchedTicks = 0;
        uint16_t lastEpoch = 0;
        const int64_t PROGRESS_INTERVAL = std::max<int64_t>(totalTicks / 20, 100); // ~5% or every 100 ticks
        std::vector<TickVote> archivedVotes; // reused between ticks

        for (uint32_t tick = fromTick; tick <= toTick; ++tick) {
            // Check if shutdown is requested
            if (stopFlag_.load()) {
                Logger::get()->debug("TickStream catch-up {} aborted: shutdown requested", subId);
                return;
            }

            // Check if connection is still valid
            if (!conn->connected()) {
                Logger::get()->debug("TickStream catch-up {} aborted: connection closed", subId);
                break;
            }

            // Check if subscription still exists
            TickStreamFilter filter;
            {
                std::shared_lock lock(mutex_);
                auto it = subscriptions_.find(subId);
                if (it == subscriptions_.end() || it->second.conn != conn) {
                    Logger::get()->debug("TickStream catch-up {} aborted: subscription removed", subId);
                    return;
                }
                filter = it->second.tickStreamFilter;
            }

            // Wait until the indexer has processed this tick before we read
            // its logs. Without this, a subscriber that connects right after
            // an epoch restart can race past the new epoch's initTick before
            // SC_INITIALIZE_TX / SC_BEGIN_EPOCH_TX log events are indexed and
            // miss them entirely. The wait is a no-op when catch-up is far
            // behind the cursor (gCurrentIndexingTick is already past tick).
            while (gCurrentIndexingTick.load() < tick) {
                // Virtual end-epoch tick is never indexed; don't wait for it.
                if (gIsEndEpoch.load() && tick == gCurrentVerifyLoggingTick.load()) break;
                if (stopFlag_.load() || !conn->connected()) break;
                SLEEP(100);
            }
            if (stopFlag_.load() || !conn->connected()) break;

            // Numerical-gap detection: if `tick` is past the recorded end
            // of `lastEpoch` AND before the next epoch's recorded init tick,
            // we're traversing the dead range between epochs. Emit a single
            // synthetic "epochBoundary" event and jump the cursor straight
            // to the next epoch's init tick instead of iterating thousands
            // of empty placeholders.
            if (lastEpoch != 0) {
                uint32_t endOfLastEpoch = 0;
                if (db_get_u32("end_epoch_tick:" + std::to_string(lastEpoch), endOfLastEpoch)
                    && endOfLastEpoch > 0 && tick > endOfLastEpoch)
                {
                    uint32_t nextInitTick = 0;
                    if (db_get_u32("init_tick:" + std::to_string(lastEpoch + 1), nextInitTick)
                        && nextInitTick > tick)
                    {
                        const int64_t skipped =
                            static_cast<int64_t>(nextInitTick) - static_cast<int64_t>(endOfLastEpoch) - 1;
                        sendEpochBoundary(conn, subId,
                                          lastEpoch,
                                          static_cast<uint16_t>(lastEpoch + 1),
                                          endOfLastEpoch, nextInitTick, skipped);
                        Logger::get()->debug(
                            "TickStream catch-up {}: epoch boundary {}→{}, jumping {} → {} (skipped {})",
                            subId, lastEpoch, lastEpoch + 1, tick, nextInitTick, skipped);
                        // Update sub.lastTick so a disconnect-and-resume
                        // doesn't replay the gap.
                        {
                            std::unique_lock lock(mutex_);
                            auto it = subscriptions_.find(subId);
                            if (it != subscriptions_.end()) {
                                it->second.lastTick = nextInitTick - 1;
                            }
                        }
                        // Advance lastEpoch so we don't re-emit the boundary
                        // on the next iteration. The for-loop's ++tick will
                        // land us on nextInitTick.
                        lastEpoch = static_cast<uint16_t>(lastEpoch + 1);
                        tick = nextInitTick - 1;
                        continue;
                    }
                }
            }

            // Get tick data from DB. If it's missing the tick may be
            // quorum-skipped (e.g. the empty first tick of an epoch) or
            // evicted under lastNTick storage. Don't drop it from the stream
            // — emit a placeholder so clients see every tick in the requested
            // range. The skipEmptyTicks filter below still suppresses fully
            // empty ticks when the client opts in.
            TickData td{};
            bool hasTickData = db_try_get_tick_data(tick, td, archivedVotes);

            // Pick an epoch even when tick data is missing so log lookups
            // and downstream JSON fields remain meaningful.
            uint16_t epoch = td.epoch;
            if (epoch == 0) {
                epoch = (lastEpoch != 0) ? lastEpoch : gCurrentProcessingEpoch.load();
            }
            if (hasTickData) {
                lastEpoch = epoch;
            }

            // Get logs for this tick
            bool success = false;
            std::vector<LogEvent> logs = db_get_logs_by_tick_range(epoch, tick, tick, success);

            // Get log ranges
            LogRangesPerTxInTick lr{-1};
            bool logRangesAvailable = db_try_get_log_ranges(tick, lr);

            // The DB can hold tick data the quorum rejected. Drop it like the indexer
            // does for live ticks, otherwise a replay sends different timestamps than
            // the live stream. Must run after `epoch` was taken from td. hasTickData stays
            // true: the end-epoch backfill below would stamp the logs with the time of tick - 1.
            ApiHelpers::discardTickDataIfVotedEmpty(tick, lr, archivedVotes, td);

            // End-epoch overlap. The virtual end-tick of epoch N has the same
            // tick number as the init-tick of epoch N+1. At the boundary, the
            // previous epoch's `tick_log_range:<endTick>` and `log_ranges:<endTick>`
            // are renamed away by the verifier so the new epoch can reuse the
            // tick number — which means db_get_logs_by_tick_range above misses
            // SC_END_EPOCH_TX log events. Recover them via the backup keys and
            // merge into this tick's stream.
            // The endTick we're looking for may belong to either:
            //  - `epoch - 1` (CONTIGUOUS cutover: the new epoch's initTick
            //    overwrote tick_data, so td.epoch is the new epoch).
            //  - `epoch` itself (GAP cutover: tick_data still belongs to the
            //    ending epoch because the next epoch's initTick is later).
            // Check both candidates; whichever has end_epoch_tick == tick is
            // the source epoch for the SC_END_EPOCH log batch.
            std::vector<LogEvent> endEpochLogs;
            LogRangesPerTxInTick endLr{-1};
            bool isEndEpochTick = false;
            uint16_t matchedCandidate = 0;
            {
                std::vector<uint16_t> candidates;
                if (epoch > 0) candidates.push_back(static_cast<uint16_t>(epoch - 1));
                if (epoch != 0) candidates.push_back(epoch);
                for (uint16_t candidate : candidates) {
                    uint32_t candidateEndTick = 0;
                    if (!db_get_u32("end_epoch_tick:" + std::to_string(candidate), candidateEndTick))
                        continue;
                    if (candidateEndTick != tick) continue;
                    isEndEpochTick = true;
                    matchedCandidate = candidate;
                    long long endStart = -1, endLength = -1;
                    if (db_get_endepoch_log_range_info(candidate, endStart, endLength, endLr)
                        && endStart >= 0 && endLength > 0)
                    {
                        endEpochLogs = db_try_get_logs(candidate, endStart, endStart + endLength - 1);
                    }
                    if (!endEpochLogs.empty()) break;
                }
            }
            // Live serving window: end_epoch_tick key lands only after the reorg.
            if (!isEndEpochTick && gIsEndEpoch.load() && tick == gCurrentVerifyLoggingTick.load()) {
                isEndEpochTick = true;
            }
            // Same-epoch only: logIds are per-epoch, cross-epoch equality means distinct events.
            if (!endEpochLogs.empty() && !logs.empty() && matchedCandidate == epoch) {
                // Drop backup logs already present live (keys coexist until the rename runs).
                std::unordered_set<uint64_t> liveIds;
                for (const auto& l : logs) liveIds.insert(l.getLogId());
                endEpochLogs.erase(std::remove_if(endEpochLogs.begin(), endEpochLogs.end(),
                    [&](const LogEvent& l) { return liveIds.count(l.getLogId()) != 0; }),
                    endEpochLogs.end());
            }
            if (isEndEpochTick && !hasTickData) {
                ApiHelpers::backfillTickTimeFromPrev(tick, td);
            }

            // Build and filter transactions
            std::vector<StreamTx> matchedTxs;
            size_t totalTxs = 0;
            for (int i = 0; i < NUMBER_OF_TRANSACTIONS_PER_TICK; ++i) {
                if (td.transactionDigests[i] == m256i::zero()) continue;
                totalTxs++;

                std::string txHash = td.transactionDigests[i].toQubicHash();
                std::vector<uint8_t> txData;
                if (!db_try_get_transaction(txHash, txData)) continue;

                Transaction* tx = reinterpret_cast<Transaction*>(txData.data());
                if (!tx) continue;

                StreamTx stx;
                stx.hash = txHash;
                stx.from = getIdentity(tx->sourcePublicKey, false);
                stx.to = getIdentity(tx->destinationPublicKey, false);
                stx.amount = tx->amount;
                stx.inputType = tx->inputType;
                stx.inputSize = tx->inputSize;

                // Copy input data if present
                if (tx->inputSize > 0 && txData.size() >= sizeof(Transaction) + tx->inputSize) {
                    const uint8_t* inputPtr = txData.data() + sizeof(Transaction);
                    stx.inputData.assign(inputPtr, inputPtr + tx->inputSize);
                }

                // Compute execution status directly from log ranges + tick logs.
                // Mark as pending when log ranges haven't been written yet so
                // catch-up clients don't see transient "failed" statuses.
                if (!logRangesAvailable) {
                    stx.pending = true;
                    stx.executed = false;
                    stx.logIdFrom = -1;
                    stx.logIdLength = 0;
                } else if (lr.length[i] > 0 && lr.fromLogId[i] >= 0) {
                    stx.executed = ApiHelpers::isTxExecuted(*tx, lr.fromLogId[i], lr.length[i], logs);
                    stx.logIdFrom = lr.fromLogId[i];
                    stx.logIdLength = lr.length[i];
                } else {
                    stx.executed = false;
                    stx.logIdFrom = -1;
                    stx.logIdLength = 0;
                }

                // Check if matches any filter
                if (matchesAnyTxFilter(stx.from, stx.to, stx.amount, stx.inputType, filter)) {
                    matchedTxs.push_back(std::move(stx));
                }
            }

            // Collect matching logs
            std::vector<std::pair<LogEvent, int>> matchedLogs;
            for (const auto& log : logs) {
                if (matchesAnyLogFilter(log, filter)) {
                    int txIndex = 0;
                    uint64_t logId = log.getLogId();
                    for (int i = 0; i < LOG_TX_PER_TICK; ++i) {
                        if (lr.fromLogId[i] >= 0 && lr.length[i] > 0) {
                            if (static_cast<int64_t>(logId) >= lr.fromLogId[i] &&
                                static_cast<int64_t>(logId) < lr.fromLogId[i] + lr.length[i]) {
                                txIndex = i;
                                break;
                            }
                        }
                    }
                    matchedLogs.emplace_back(log, txIndex);
                }
            }

            // Merge recovered end-epoch logs; txIndex resolved via backed-up end-epoch log ranges.
            for (const auto& log : endEpochLogs) {
                if (matchesAnyLogFilter(log, filter)) {
                    int txIndex = SC_END_EPOCH_TX;
                    uint64_t logId = log.getLogId();
                    for (int i = 0; i < LOG_TX_PER_TICK; ++i) {
                        if (endLr.fromLogId[i] >= 0 && endLr.length[i] > 0) {
                            if (static_cast<int64_t>(logId) >= endLr.fromLogId[i] &&
                                static_cast<int64_t>(logId) < endLr.fromLogId[i] + endLr.length[i]) {
                                txIndex = i;
                                break;
                            }
                        }
                    }
                    matchedLogs.emplace_back(log, txIndex);
                }
            }

            // Check if we should skip this tick
            bool hasMatches = !matchedTxs.empty() || !matchedLogs.empty();
            bool isHeartbeatTick = (tick % 120 == 0);

            processedTicks++;
            if (hasMatches) matchedTicks++;

            // Send progress report periodically
            if (processedTicks % PROGRESS_INTERVAL == 0) {
                sendCatchUpProgress(conn, subId, processedTicks, totalTicks, matchedTicks, epoch, tick);
            }

            if (filter.skipEmptyTicks && !hasMatches && !isHeartbeatTick) {
                continue;
            }

            // Build and send JSON message with controlled field order
            std::string tickJsonStr = buildTickStreamJsonString(
                tick, epoch, true, td,
                matchedTxs, matchedLogs,
                totalTxs, logs.size() + endEpochLogs.size(),
                filter.includeInputData, archivedVotes);

            std::string msg = "{\"jsonrpc\":\"2.0\",\"method\":\"qubic_subscription\",\"params\":{\"subscription\":\"" +
                              subId + "\",\"result\":" + tickJsonStr + "}}";

            try {
                conn->send(msg);
            } catch (const std::exception& e) {
                Logger::get()->warn("Failed to send catch-up message: {}", e.what());
                break;
            }

            // Update lastTick
            {
                std::unique_lock lock(mutex_);
                auto it = subscriptions_.find(subId);
                if (it != subscriptions_.end()) {
                    it->second.lastTick = tick;
                }
            }

            // Small delay to avoid overwhelming the client
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }

        // Drain pending ticks that arrived during catch-up
        while (true) {
            // Check if shutdown is requested
            if (stopFlag_.load()) {
                Logger::get()->debug("TickStream {} pending drain aborted: shutdown requested", subId);
                return;
            }

            // Check if connection is still valid
            if (!conn->connected()) {
                Logger::get()->debug("TickStream {} pending drain aborted: connection closed", subId);
                break;
            }

            // Get next pending tick (if any) and filter config
            std::optional<PendingTickData> pendingTick;
            TickStreamFilter filter;
            {
                std::unique_lock lock(mutex_);
                auto it = subscriptions_.find(subId);
                if (it == subscriptions_.end() || it->second.conn != conn) {
                    Logger::get()->debug("TickStream {} pending drain aborted: subscription removed", subId);
                    return;
                }

                if (it->second.pendingTicks.empty()) {
                    // No more pending ticks - mark catch-up as complete
                    it->second.catchUpInProgress = false;
                    uint32_t lastTick = it->second.lastTick;
                    Logger::get()->info("TickStream catch-up {} complete (processed={}, matched={})",
                                       subId, processedTicks, matchedTicks);
                    lock.unlock();
                    sendCatchUpComplete(conn, subId, processedTicks, matchedTicks, lastEpoch, lastTick);
                    break;
                }

                // Take the first pending tick
                pendingTick = std::move(it->second.pendingTicks.front());
                it->second.pendingTicks.erase(it->second.pendingTicks.begin());
                filter = it->second.tickStreamFilter;

                // Skip if we've already sent this tick
                if (pendingTick->tick <= it->second.lastTick) {
                    Logger::get()->debug("TickStream {} skipping pending tick {}: already sent",
                                        subId, pendingTick->tick);
                    continue;
                }
            }

            if (!pendingTick) break;

            // Process the pending tick (similar to real-time processing)
            uint32_t tick = pendingTick->tick;
            uint16_t epoch = pendingTick->epoch;
            const TickData& td = pendingTick->td;
            const std::vector<LogEvent>& logs = pendingTick->logs;

            // Get log ranges
            LogRangesPerTxInTick lr{-1};
            bool logRangesAvailable = db_try_get_log_ranges(tick, lr);

            // Build and filter transactions
            std::vector<StreamTx> matchedTxs;
            size_t totalTxs = 0;
            for (int i = 0; i < NUMBER_OF_TRANSACTIONS_PER_TICK; ++i) {
                if (td.transactionDigests[i] == m256i::zero()) continue;
                totalTxs++;

                std::string txHash = td.transactionDigests[i].toQubicHash();
                std::vector<uint8_t> txData;
                if (!db_try_get_transaction(txHash, txData)) continue;

                Transaction* tx = reinterpret_cast<Transaction*>(txData.data());
                if (!tx) continue;

                StreamTx stx;
                stx.hash = txHash;
                stx.from = getIdentity(tx->sourcePublicKey, false);
                stx.to = getIdentity(tx->destinationPublicKey, false);
                stx.amount = tx->amount;
                stx.inputType = tx->inputType;
                stx.inputSize = tx->inputSize;

                // Copy input data if present
                if (tx->inputSize > 0 && txData.size() >= sizeof(Transaction) + tx->inputSize) {
                    const uint8_t* inputPtr = txData.data() + sizeof(Transaction);
                    stx.inputData.assign(inputPtr, inputPtr + tx->inputSize);
                }

                // Compute execution status directly from log ranges + tick logs.
                // Mark as pending when log ranges haven't been written yet so
                // catch-up clients don't see transient "failed" statuses.
                if (!logRangesAvailable) {
                    stx.pending = true;
                    stx.executed = false;
                    stx.logIdFrom = -1;
                    stx.logIdLength = 0;
                } else if (lr.length[i] > 0 && lr.fromLogId[i] >= 0) {
                    stx.executed = ApiHelpers::isTxExecuted(*tx, lr.fromLogId[i], lr.length[i], logs);
                    stx.logIdFrom = lr.fromLogId[i];
                    stx.logIdLength = lr.length[i];
                } else {
                    stx.executed = false;
                    stx.logIdFrom = -1;
                    stx.logIdLength = 0;
                }

                // Check if matches any filter
                if (matchesAnyTxFilter(stx.from, stx.to, stx.amount, stx.inputType, filter)) {
                    matchedTxs.push_back(std::move(stx));
                }
            }

            // Collect matching logs
            std::vector<std::pair<LogEvent, int>> matchedLogs;
            for (const auto& log : logs) {
                if (matchesAnyLogFilter(log, filter)) {
                    int txIndex = 0;
                    uint64_t logId = log.getLogId();
                    for (int i = 0; i < LOG_TX_PER_TICK; ++i) {
                        if (lr.fromLogId[i] >= 0 && lr.length[i] > 0) {
                            if (static_cast<int64_t>(logId) >= lr.fromLogId[i] &&
                                static_cast<int64_t>(logId) < lr.fromLogId[i] + lr.length[i]) {
                                txIndex = i;
                                break;
                            }
                        }
                    }
                    matchedLogs.emplace_back(log, txIndex);
                }
            }

            // (Pending-tick path gets end-epoch logs via indexer's onVerifiedTick push; no backup-key recovery needed.)

            // Check if we should skip this tick
            bool hasMatches = !matchedTxs.empty() || !matchedLogs.empty();
            bool isHeartbeatTick = (tick % 120 == 0);

            if (filter.skipEmptyTicks && !hasMatches && !isHeartbeatTick) {
                // Update lastTick even when skipping
                std::unique_lock lock(mutex_);
                auto it = subscriptions_.find(subId);
                if (it != subscriptions_.end()) {
                    it->second.lastTick = tick;
                }
                continue;
            }

            // Build and send JSON message (not catch-up since these are live ticks)
            std::string tickJsonStr = buildTickStreamJsonString(
                tick, epoch, false, td,
                matchedTxs, matchedLogs,
                totalTxs, logs.size(),
                filter.includeInputData);

            std::string msg = "{\"jsonrpc\":\"2.0\",\"method\":\"qubic_subscription\",\"params\":{\"subscription\":\"" +
                              subId + "\",\"result\":" + tickJsonStr + "}}";

            try {
                conn->send(msg);
            } catch (const std::exception& e) {
                Logger::get()->warn("Failed to send pending tick message: {}", e.what());
                break;
            }

            // Update lastTick
            {
                std::unique_lock lock(mutex_);
                auto it = subscriptions_.find(subId);
                if (it != subscriptions_.end()) {
                    it->second.lastTick = tick;
                }
            }

            // Small delay to avoid overwhelming the client
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }

        // Final check to mark complete if we exited early
        {
            bool wasCatchingUp = false;
            uint32_t lastTick = 0;
            {
                std::unique_lock lock(mutex_);
                auto it = subscriptions_.find(subId);
                if (it != subscriptions_.end() && it->second.catchUpInProgress) {
                    it->second.catchUpInProgress = false;
                    it->second.pendingTicks.clear();
                    lastTick = it->second.lastTick;
                    wasCatchingUp = true;
                    Logger::get()->info("TickStream catch-up {} complete (processed={}, matched={})",
                                       subId, processedTicks, matchedTicks);
                }
            }
            if (wasCatchingUp) {
                sendCatchUpComplete(conn, subId, processedTicks, matchedTicks, lastEpoch, lastTick);
            }
        }
        } catch (const std::exception& e) {
            Logger::get()->critical("TickStream catch-up {} aborted by exception: {}", subId, e.what());
        } catch (...) {
            Logger::get()->critical("TickStream catch-up {} aborted by unknown exception", subId);
        }
    }).detach();
}

void QubicSubscriptionManager::performLogsCatchUp(
    const drogon::WebSocketConnectionPtr& conn,
    const std::string& subId,
    uint16_t epoch, int64_t fromLogId)
{
    // Run catch-up in a separate thread to avoid blocking
    activeCatchUpThreads_.fetch_add(1);
    std::thread([this, conn, subId, epoch, fromLogId]() {
        // RAII guard to decrement thread count on exit
        struct ThreadGuard {
            std::atomic<int>& counter;
            ~ThreadGuard() { counter.fetch_sub(1); }
        } guard{activeCatchUpThreads_};

        // Detached thread: drogon does not catch here, so an uncaught exception
        // would terminate the whole process. Guard the entire body.
        try {
        Logger::get()->info("Starting Logs catch-up {} from epoch {} logId {}", subId, epoch, fromLogId);

        int64_t totalProcessed = 0;
        int64_t totalMatched = 0;
        int64_t lastProgressAt = 0;
        const int64_t PROGRESS_INTERVAL = 100000;  // Report every 100000 logs processed

        const int64_t BATCH_SIZE = 1000;  // Fetch 1000 logs at a time
        const int64_t QUEUE_THRESHOLD = 10000;  // Start queuing when within this range

        int64_t currentLogId = fromLogId;
        // Catch-up walks forward across epoch boundaries: it starts at the resume
        // epoch and advances through every epoch up to the live one. Resuming with
        // an earlier-epoch cursor (e.g. a reconnect across an epoch flip) must not
        // stop at that epoch's head, or the newer epoch's pre-reconnect logs (stored
        // under a later epoch, never fetched and never queued) are skipped forever.
        uint16_t catchUpEpoch = epoch;
        TickData td{0};
        LogRangesPerTxInTick lr{-1};
        std::vector<int> logTxOrder;

        // End-epoch fallback ranges, (re)loaded per epoch (per-log refetch of 64KB blobs too heavy).
        uint32_t endEpochTick = 0;
        LogRangesPerTxInTick endLr{-1};
        std::vector<int> endLrOrder;
        bool endLrLoaded = false;
        auto loadEndEpochState = [&](uint16_t ep) {
            endEpochTick = 0;
            db_get_u32("end_epoch_tick:" + std::to_string(ep), endEpochTick);
            endLrOrder.clear();
            endLrLoaded = false;
        };
        loadEndEpochState(catchUpEpoch);

        while (true) {
            // Check if shutdown is requested
            if (stopFlag_.load()) {
                Logger::get()->debug("Logs catch-up {} aborted: shutdown requested", subId);
                return;
            }

            // Check if connection is still valid
            if (!conn->connected()) {
                Logger::get()->debug("Logs catch-up {} aborted: connection closed", subId);
                break;
            }

            // Check if subscription still exists and get filter
            LogFilter filter;
            QubicSubscriptionType subType;
            {
                std::shared_lock lock(mutex_);
                auto it = subscriptions_.find(subId);
                if (it == subscriptions_.end()) {
                    Logger::get()->debug("Logs catch-up {} aborted: subscription removed", subId);
                    return;
                }
                filter = it->second.filter;
                subType = it->second.type;
            }

            // Which epoch are we currently replaying, and is it the live one?
            uint16_t liveEpoch = gCurrentProcessingEpoch.load();
            bool isLiveEpoch = (catchUpEpoch >= liveEpoch);

            // Get current latest log ID for the epoch being caught up.
            int64_t latestLogId = db_get_latest_log_id(catchUpEpoch);
            if (latestLogId < 0) {
                if (!isLiveEpoch) {
                    // Historical epoch with no retained logs: advance to the next.
                    // NOTE: db_get_latest_log_id is redis-only, so an epoch whose
                    // status key has been evicted reads -1 and is skipped. That only
                    // affects DEEP historical resumes; a reconnect across one boundary
                    // (the common case) still has both epochs' status keys present.
                    catchUpEpoch++;
                    currentLogId = 0;              // logIds restart at 0 each epoch
                    loadEndEpochState(catchUpEpoch);
                    continue;
                }
                // Live epoch, no logs yet: wait and retry.
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
                continue;
            }

            // Queue mode (arm onNewLogs to buffer real-time logs into pendingLogs)
            // applies ONLY to the live epoch: pendingLogs holds live logs of the
            // CURRENT epoch, so arming it while replaying historical epochs would
            // buffer them for the whole backfill. Live logs that arrive while we are
            // still on a historical epoch are dropped from the stream, but they are
            // stored under the live epoch and get replayed from the DB when we reach it.
            if (isLiveEpoch) {
                int64_t remaining = latestLogId - currentLogId;
                if (remaining <= QUEUE_THRESHOLD) {
                    {
                        std::unique_lock lock(mutex_);
                        auto it = subscriptions_.find(subId);
                        if (it != subscriptions_.end()) {
                            it->second.lastLogId = currentLogId;
                            // catchUpInProgress stays true, but now logs will be queued
                        }
                    }
                    Logger::get()->debug("Logs catch-up {} entering queue mode at epoch {} logId {} (remaining: {})",
                                        subId, catchUpEpoch, currentLogId, remaining);
                }
            }

            // Determine batch end
            int64_t batchEnd = std::min(currentLogId + BATCH_SIZE - 1, latestLogId);

            // Fetch logs in batch
            for (int64_t logId = currentLogId; logId <= batchEnd; ++logId) {
                // Check for abort conditions periodically
                if (logId % 100 == 0) {
                    if (stopFlag_.load() || !conn->connected()) {
                        break;
                    }
                    std::shared_lock lock(mutex_);
                    if (subscriptions_.find(subId) == subscriptions_.end()) {
                        break;
                    }
                }

                LogEvent log;
                if (!db_try_get_log(catchUpEpoch, static_cast<uint64_t>(logId), log)) {
                    // Log not found, skip
                    continue;
                }

                // Get tick data if needed
                if (log.getTick() != td.tick || log.getEpoch() != td.epoch) {
                    db_try_get_tick_data(log.getTick(), td);
                    db_try_get_log_ranges(log.getTick(), lr);
                    logTxOrder = lr.sort();
                }

                // Find transaction index for this log
                int txIndex = -1;
                for (int i = 0; i < LOG_TX_PER_TICK; ++i) {
                    if (lr.fromLogId[i] >= 0 && lr.length[i] > 0) {
                        if (static_cast<int64_t>(logId) >= lr.fromLogId[i] &&
                            static_cast<int64_t>(logId) < lr.fromLogId[i] + lr.length[i]) {
                            txIndex = i;
                            break;
                        }
                    }
                }
                if (txIndex == -1 && endEpochTick != 0 && log.getTick() == endEpochTick) {
                    // Per-tick ranges miss END_EPOCH logs after key migration; use cached fallback.
                    if (!endLrLoaded) {
                        for (const char* prefix : {"end_epoch:log_ranges:", "backup_end_epoch:log_ranges:"}) {
                            if (db_try_get_log_ranges_with_key(prefix + std::to_string(catchUpEpoch), endLr)) {
                                endLrLoaded = true;
                                endLrOrder = endLr.sort();
                                break;
                            }
                        }
                        if (!endLrLoaded) endEpochTick = 0;
                    }
                    if (endLrLoaded) {
                        int pos = endLr.scanTxId(endLrOrder, 0, logId);
                        if (pos != -1) txIndex = endLrOrder[pos];
                    }
                }
                if (txIndex == -1) txIndex = 0;

                // Convert to log format
                Json::Value qubicLog = log.parseToJsonValueWithExtraData(td, txIndex);

                // Get source/destination identities for filtering (from body.from/to)
                std::string sourceIdentity;
                std::string destIdentity;
                if (qubicLog.isMember("body") && qubicLog["body"].isObject()) {
                    const auto& body = qubicLog["body"];
                    if (body.isMember("from")) {
                        sourceIdentity = body["from"].asString();
                    }
                    if (body.isMember("to")) {
                        destIdentity = body["to"].asString();
                    }
                    // Also check sourcePublicKey/destinationPublicKey for asset transfers
                    if (body.isMember("sourcePublicKey")) {
                        sourceIdentity = body["sourcePublicKey"].asString();
                    }
                    if (body.isMember("destinationPublicKey")) {
                        destIdentity = body["destinationPublicKey"].asString();
                    }
                }

                // Check if log matches filter
                totalProcessed++;
                if (!matchesFilter(log, filter, sourceIdentity, destIdentity)) {
                    continue;
                }

                totalMatched++;

                // Add isCatchUp field
                qubicLog["isCatchUp"] = true;

                // Send the log
                try {
                    sendSubscriptionMessage(conn, subId, qubicLog);
                } catch (const std::exception& e) {
                    Logger::get()->warn("Failed to send catch-up log: {}", e.what());
                    break;
                }

                // Small delay to avoid overwhelming the client
                std::this_thread::sleep_for(std::chrono::microseconds(100));
            }

            // Update current position
            currentLogId = batchEnd + 1;

            // Send progress report periodically
            if (totalProcessed - lastProgressAt >= PROGRESS_INTERVAL) {
                int64_t estimatedTotal = latestLogId - fromLogId + 1;
                sendCatchUpProgress(conn, subId, totalProcessed, estimatedTotal, totalMatched, catchUpEpoch, currentLogId - 1);
                lastProgressAt = totalProcessed;
            }

            // Finished this epoch's logs.
            if (currentLogId > latestLogId) {
                if (catchUpEpoch < liveEpoch) {
                    // More epochs between here and the live head: advance and keep
                    // replaying from the next epoch's first log. This is what fixes
                    // cross-epoch resume -- otherwise the newer epoch's head is skipped.
                    Logger::get()->info("Logs catch-up {} finished epoch {} (to logId {}); advancing to epoch {}",
                                        subId, catchUpEpoch, latestLogId, catchUpEpoch + 1);
                    catchUpEpoch++;
                    currentLogId = 0;
                    loadEndEpochState(catchUpEpoch);
                    continue;
                }
                break;   // reached the live epoch's head
            }

            // Small delay between batches
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }

        // Drain pending logs that arrived during catch-up
        while (true) {
            if (stopFlag_.load()) {
                Logger::get()->debug("Logs catch-up {} pending drain aborted: shutdown", subId);
                return;
            }

            if (!conn->connected()) {
                Logger::get()->debug("Logs catch-up {} pending drain aborted: connection closed", subId);
                break;
            }

            // Get next pending log (if any) and filter config
            std::optional<PendingLogEvent> pendingLog;
            LogFilter filter;
            {
                std::unique_lock lock(mutex_);
                auto it = subscriptions_.find(subId);
                if (it == subscriptions_.end()) {
                    return;
                }
                if (!it->second.pendingLogs.empty()) {
                    pendingLog = it->second.pendingLogs.front();
                    it->second.pendingLogs.erase(it->second.pendingLogs.begin());
                    filter = it->second.filter;
                } else {
                    // No more pending logs, mark catch-up complete
                    it->second.catchUpInProgress = false;
                    it->second.lastLogId = -1;
                    Logger::get()->info("Logs catch-up {} complete (processed={}, matched={})",
                                       subId, totalProcessed, totalMatched);
                    lock.unlock();
                    sendCatchUpComplete(conn, subId, totalProcessed, totalMatched, catchUpEpoch, currentLogId - 1);
                    return;
                }
            }

            if (!pendingLog) {
                continue;
            }

            // Check if log matches filter
            if (!matchesFilter(pendingLog->log, filter,
                              pendingLog->sourceIdentity, pendingLog->destIdentity)) {
                continue;
            }

            // Get tick data for the log
            TickData pendingTd{0};
            LogRangesPerTxInTick pendingLr{-1};
            db_try_get_tick_data(pendingLog->log.getTick(), pendingTd);
            db_try_get_log_ranges(pendingLog->log.getTick(), pendingLr);

            // Find transaction index
            int txIndex = 0;
            int64_t logId = pendingLog->log.getLogId();
            for (int i = 0; i < LOG_TX_PER_TICK; ++i) {
                if (pendingLr.fromLogId[i] >= 0 && pendingLr.length[i] > 0) {
                    if (logId >= pendingLr.fromLogId[i] &&
                        logId < pendingLr.fromLogId[i] + pendingLr.length[i]) {
                        txIndex = i;
                        break;
                    }
                }
            }

            // Convert to log format
            Json::Value qubicLog = pendingLog->log.parseToJsonValueWithExtraData(pendingTd, txIndex);
            // No isCatchUp field for real-time logs

            try {
                sendSubscriptionMessage(conn, subId, qubicLog);
            } catch (const std::exception& e) {
                Logger::get()->warn("Failed to send pending log: {}", e.what());
                break;
            }

            std::this_thread::sleep_for(std::chrono::microseconds(100));
        }

        // Final cleanup
        {
            bool wasCatchingUp = false;
            {
                std::unique_lock lock(mutex_);
                auto it = subscriptions_.find(subId);
                if (it != subscriptions_.end() && it->second.catchUpInProgress) {
                    it->second.catchUpInProgress = false;
                    it->second.pendingLogs.clear();
                    it->second.lastLogId = -1;
                    wasCatchingUp = true;
                    Logger::get()->info("Logs catch-up {} complete (processed={}, matched={})",
                                       subId, totalProcessed, totalMatched);
                }
            }
            if (wasCatchingUp) {
                sendCatchUpComplete(conn, subId, totalProcessed, totalMatched, catchUpEpoch, currentLogId - 1);
            }
        }
        } catch (const std::exception& e) {
            Logger::get()->critical("Logs catch-up {} aborted by exception: {}", subId, e.what());
        } catch (...) {
            Logger::get()->critical("Logs catch-up {} aborted by unknown exception", subId);
        }
    }).detach();
}

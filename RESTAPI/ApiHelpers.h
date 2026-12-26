#pragma once

#include <string>
#include <cstdint>
#include <cstring>
#include <vector>
#include "Entity.h"
#include "structs.h"
#include "logEventCore/LogEvent.h"
#include <json/json.h>

// ============================================================================
// Shared Data Structures for API responses
// ============================================================================

struct BalanceInfo {
    int64_t incomingAmount = 0;
    int64_t outgoingAmount = 0;
    int64_t balance = 0;
    uint32_t numberOfIncomingTransfers = 0;
    uint32_t numberOfOutgoingTransfers = 0;
    uint32_t latestIncomingTransferTick = 0;
    uint32_t latestOutgoingTransferTick = 0;
    uint32_t currentTick = 0;
    bool isBeingProcessed = false;
    bool found = false;
    std::string error;
};

struct AssetBalanceInfo {
    int64_t ownershipBalance = 0;
    int64_t possessionBalance = 0;
    bool found = false;
    std::string error;
};

struct TransactionInfo {
    std::string hash;
    std::string from;
    std::string to;
    int64_t amount = 0;
    uint32_t tick = 0;
    uint16_t inputSize = 0;
    uint16_t inputType = 0;
    std::string inputData;  // hex encoded

    // Indexed info (may not be available)
    bool hasIndexedInfo = false;
    bool pending = false;           // tick not log-verified yet; executed is unknown
    int transactionIndex = -1;
    int64_t logIdFrom = -1;
    int64_t logIdTo = -1;
    uint64_t timestamp = 0;
    bool executed = false;

    bool found = false;
    std::string error;
};

struct EpochInfo {
    uint16_t epoch = 0;
    uint32_t initialTick = 0;
    uint32_t endTick = 0;
    int64_t endTickStartLogId = -1;
    int64_t endTickEndLogId = -1;
    int64_t latestLogId = -1;
    uint32_t currentTick = 0;
    uint32_t lastIndexedTick = 0;
    bool found = false;
    std::string error;
};

struct SyncStatus {
    uint16_t epoch = 0;
    uint32_t initialTick = 0;
    uint32_t currentFetchingTick = 0;
    uint32_t currentFetchingLogTick = 0;
    uint32_t currentVerifyLoggingTick = 0;
    uint32_t currentIndexingTick = 0;
    uint32_t lastSeenNetworkTick = 0;  // 0 = unknown
    uint32_t targetTickVoteSignature = TARGET_TICK_VOTE_SIGNATURE;
    uint64_t computorListSignature = 0;
    bool isSyncing = false;
    double progress = 0.0;
};

struct BroadcastResult {
    bool success = false;
    std::string txHash;      // Transaction hash (60-char Qubic format) on success
    std::string error;       // Error message on failure
};

struct SmartContractQueryResult {
    bool success = false;
    bool pending = false;    // True if query was enqueued but result not yet available
    uint32_t nonce = 0;
    std::string data;        // hex-encoded response data
    std::string error;
};

// ============================================================================
// Shared Helper Functions (Core Logic)
// ============================================================================

namespace ApiHelpers {

// Get balance information for an identity (60-char Qubic format)
BalanceInfo getBalanceInfo(const std::string& identity);

// Get asset balance for an identity
AssetBalanceInfo getAssetBalanceInfo(const std::string& identity,
                                      const std::string& assetIssuer,
                                      const std::string& assetName,
                                      uint32_t manageSCIndex = 0);

// Get transaction by hash (60-char Qubic format)
TransactionInfo getTransactionInfo(const std::string& txHash);

// Direct-lookup transaction execution details — computed from primary data
// (tick data + log ranges + logs) without relying on the itx: index.
// Used by transaction-receipt / status endpoints so responses are always
// correct regardless of indexer state or spam-filter settings.
struct TxExecutionDetails {
    bool resolved = false;          // tx was found in the tick's digests
    bool pending = false;           // tick not yet log-verified; executed/logs unknown
    int transactionIndex = -1;
    long long fromLogId = -1;
    long long toLogId = -1;
    uint64_t timestamp = 0;         // unix millis; 0 if unknown
    bool executed = false;
    std::vector<LogEvent> logs;
};

// tx and td must refer to the same transaction / tick. txHash is the
// 60-char lowercase Qubic hash of the transaction.
TxExecutionDetails computeTxExecutionDetails(const std::string& txHash,
                                             const Transaction& tx,
                                             const TickData& td);

// Determine whether a transaction executed using the tx's log range and the
// already-loaded vector of LogEvents for the whole tick. Intended for
// streaming / per-tick loops (subscription delivery, catch-up) where lr and
// tickLogs are already in hand and per-tx DB lookups would be wasteful.
// `tickLogs` is expected to contain the logs for the tick the tx belongs to.
bool isTxExecuted(const Transaction& tx,
                  long long fromLogId,
                  long long length,
                  const std::vector<LogEvent>& tickLogs);

// Resolve the epoch that owns a given tick. Reads the tick's TickData (if
// stored) to get its epoch; falls back to gCurrentProcessingEpoch if the
// tick is unknown. Used by RPC methods that take a tick range and need the
// right epoch for log lookups.
uint16_t resolveEpochForTick(uint32_t tick);

// Normalize a topic / identity string used by log-search APIs. Accepts:
//   - 60-char uppercase Qubic identity (A-Z)
//   - 60-char lowercase Qubic identity (a-z)
//   - 66-char 0x-prefixed hex public key
//   - 64-char hex public key (no prefix)
// Returns the canonical 60-char UPPERCASE Qubic identity, or empty string
// on invalid input. Callers that need lowercase (e.g. for the topic-index
// key) should `std::tolower` the result themselves.
std::string normalizeTopicIdentity(const std::string& input);

// Resolve the txIndex owning a log, falling back to the epoch's END_EPOCH
// range when the tick's normal ranges don't cover it (the virtual END_EPOCH
// tick number is reused by the next epoch, so per-tick lookup misses old
// END_EPOCH logs). Returns the index (e.g. SC_END_EPOCH_TX) or -1.
int resolveTxIndexForLog(uint16_t epoch, uint32_t tick, uint64_t logId,
                         LogRangesPerTxInTick& lrOut);

// Clears td if the quorum voted the tick empty, i.e. td is a leftover the network rejected.
// Returns true if it was cleared. td is kept while there are not enough votes to decide.
// Pass the votes from db_try_get_tick_data; they are only loaded here if that returned none.
bool discardTickDataIfVotedEmpty(uint32_t tick, const LogRangesPerTxInTick& lr,
                                 const std::vector<TickVote>& archivedVotes, TickData& td);

// Fills td's tick and date fields from tick-1, for ticks lacking tick data.
void backfillTickTimeFromPrev(uint32_t tick, TickData& td);

// Convert a TickVote to its canonical JSON representation. Shared between
// REST `/tick/{n}` and RPC `qubic_getTickByNumber` so the wire shape stays
// identical and new fields surface on both surfaces automatically.
Json::Value tickVoteToJson(const TickVote& vote);

// Get epoch information
EpochInfo getEpochInfo(uint16_t epoch);

// Get current epoch info
EpochInfo getCurrentEpochInfo();

// Get sync status
SyncStatus getSyncStatus();

// Broadcast a signed transaction
// @param signedTxHex: hex-encoded signed transaction (with or without 0x prefix)
// @return BroadcastResult with txHash on success, error message on failure
BroadcastResult broadcastTransaction(const std::string& signedTxHex);

// Query a smart contract (non-blocking: cached result, or enqueue and return pending)
// @param nonce: unique identifier for this query (used for caching)
// @param scIndex: smart contract index
// @param funcNumber: function number to call
// @param inputDataHex: hex-encoded input data (with or without 0x prefix)
// @return SmartContractQueryResult with response data or pending status
SmartContractQueryResult querySmartContract(uint32_t nonce, uint32_t scIndex,
                                             uint32_t funcNumber, const std::string& inputDataHex);

// Check if a smart contract query result is available (by nonce)
// @param nonce: unique identifier for the query
// @return SmartContractQueryResult with response data if available
SmartContractQueryResult checkSmartContractResult(uint32_t nonce, uint32_t scIndex,
                                                  uint32_t funcNumber, const std::string& inputDataHex);

// @return K12 of scIndex funcNumber and inputDataHex
m256i makeHashQuerySC(uint32_t scIndex, uint32_t funcNumber, const std::string& inputDataHex);
// ============================================================================
// Utility Functions
// ============================================================================

// Convert bytes to hex string
std::string bytesToHex(const uint8_t* data, size_t length);

// Get identity string from public key bytes
std::string getIdentityStr(const uint8_t* publicKey, bool lowercase = false);

} // namespace ApiHelpers

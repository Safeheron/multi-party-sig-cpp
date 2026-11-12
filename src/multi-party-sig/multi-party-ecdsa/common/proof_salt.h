#ifndef SAFEHERON_MULTI_PARTY_ECDSA_COMMON_PROOF_SALT_H
#define SAFEHERON_MULTI_PARTY_ECDSA_COMMON_PROOF_SALT_H

#include <string>
#include "multi-party-sig/mpc-flow/common/sid_maker.h"

namespace safeheron {
namespace multi_party_ecdsa {

/**
 * SafeHash256(session_id, item), or an empty string if session_id is empty. Used by MakeProofSalt() and
 * MakeSubSessionID().
 */
inline std::string HashWithSessionID(const std::string &session_id, const std::string &item) {
    if (session_id.empty()) return std::string();
    std::string hash;
    safeheron::mpc_flow::common::SIDMaker sid_maker;
    sid_maker.Append(session_id).Append(item).Finalize(hash);
    return hash;
}

/**
 * Salt of the zero-knowledge proofs that a party makes in a session with a session ID:
 * SafeHash256(session_id, party_id). With an empty session ID the salt is empty, and the proofs are made and verified
 * without a salt.
 * @param session_id. Session ID of the context.
 * @param party_id. ID of the party that makes the proofs.
 * @return the salt, of 32 bytes if session_id is not empty.
 */
inline std::string MakeProofSalt(const std::string &session_id, const std::string &party_id) {
    return HashWithSessionID(session_id, party_id);
}

/**
 * Session ID of the sub-session at `index` of a session: SafeHash256(session_id, index as a decimal string), or an
 * empty string if session_id is empty.
 * @param session_id. Session ID of the session.
 * @param index. Index of the sub-session, from 0.
 * @return the session ID of the sub-session, of 32 bytes if session_id is not empty.
 */
inline std::string MakeSubSessionID(const std::string &session_id, size_t index) {
    return HashWithSessionID(session_id, std::to_string(index));
}

}
}

#endif //SAFEHERON_MULTI_PARTY_ECDSA_COMMON_PROOF_SALT_H

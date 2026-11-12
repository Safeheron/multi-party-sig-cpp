

#ifndef SAFEHERON_MULTI_PARTY_ECDSA_CMP_SIGN_UTIL_H
#define SAFEHERON_MULTI_PARTY_ECDSA_CMP_SIGN_UTIL_H
#include <map>
#include <string>
#include <vector>
#include "crypto-suites/crypto-bn/bn.h"
#include "crypto-suites/crypto-curve/curve.h"
#include "crypto-suites/crypto-zkp/two_dln_proof.h"
#include "crypto-suites/crypto-zkp/pail/pail_blum_modulus_proof.h"
#include "crypto-suites/crypto-paillier/pail.h"
#include "multi-party-sig/mpc-flow/mpc-parallel-v2/mpc_context.h"


namespace safeheron {
namespace multi_party_ecdsa {
namespace cmp {

bool CheckIndexArr(const std::vector<safeheron::bignum::BN> &share_index_arr, const safeheron::bignum::BN &order);

/**
 * Check that the public share claimed for the party at `index` lies on the polynomial committed by the
 * Feldman commitment c:
 *     map_party_id_X[party_id] == Sum_m{c_m * index^m}
 * @param map_party_id_X. Public shares claimed by the dealer, keyed by party id.
 * @param c. Feldman commitment of the dealer.
 * @param threshold. Threshold of the scheme, namely the number of coefficients c must have.
 * @param party_id. Party whose public share is checked.
 * @param index. Share index of that party.
 * @param curv. Curve of the commitment.
 * @return false if c does not have exactly `threshold` coefficients, if the public share is missing, if the
 *         public share or a coefficient of c is not on the curve `curv`, or if the public share is inconsistent
 *         with the commitment.
 */
bool VerifyPublicShareAgainstCommitment(const std::map<std::string, safeheron::curve::CurvePoint> &map_party_id_X,
                                        const std::vector<safeheron::curve::CurvePoint> &c,
                                        uint32_t threshold,
                                        const std::string &party_id,
                                        const safeheron::bignum::BN &index,
                                        const safeheron::curve::Curve *curv);

int find_party_id(std::string &party_id, const std::vector<std::string> &party_id_arr);

int compare_bytes(const std::string &left, const std::string &right);

/**
 * In {t,n} HD Ecdsa Protocol, the sign key should be pretreated in ahead if t < n.
 * @param out_sign_key_base64
 * @param in_sign_key_base64
 * @param party_id_arr. Specified all the parties that would participated in HD Ecdsa Protocol.
 * @constructor
 */
bool trim_sign_key(std::string &out_sign_key_base64, const std::string &in_sign_key_base64,
                   const std::vector<std::string> &participant_id_arr);

bool prepare_data(safeheron::bignum::BN &N,
                  safeheron::bignum::BN &s,
                  safeheron::bignum::BN &t,
                  safeheron::bignum::BN &p,
                  safeheron::bignum::BN &q,
                  safeheron::bignum::BN &alpha,
                  safeheron::bignum::BN &beta);

/**
 * Check prepared key generation data (see prepare_data): N = P * Q for safe primes P = 2p + 1 and Q = 2q + 1 of at least
 * 1024 bits, s and t in (1, N) with t = s^alpha mod N, and alpha, beta in (1, N) with beta = alpha^-1 mod p*q.
 * @return true if the data is valid.
 */
bool Ntilde_range_check(const safeheron::bignum::BN &N,
                        const safeheron::bignum::BN &s,
                        const safeheron::bignum::BN &t,
                        const safeheron::bignum::BN &p,
                        const safeheron::bignum::BN &q,
                        const safeheron::bignum::BN &alpha,
                        const safeheron::bignum::BN &beta);

std::string get_err_info(safeheron::mpc_flow::mpc_parallel_v2::MPCContext *ctx);

}
}
}

#endif //SAFEHERON_MULTI_PARTY_ECDSA_CMP_SIGN_UTIL_H

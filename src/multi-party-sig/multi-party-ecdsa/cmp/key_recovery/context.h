#ifndef SAFEHERON_MULTI_PARTY_ECDSA_CMP_KEY_RECOVERY_CONTEXT_H
#define SAFEHERON_MULTI_PARTY_ECDSA_CMP_KEY_RECOVERY_CONTEXT_H
#include "crypto-suites/crypto-curve/curve.h"
#include "crypto-suites/crypto-bn/bn.h"
#include "multi-party-sig/mpc-flow/mpc-parallel-v2/mpc_context.h"
#include "multi-party-sig/multi-party-ecdsa/cmp/key_recovery/t_party.h"
#include "multi-party-sig/multi-party-ecdsa/cmp/key_recovery/round0.h"
#include "multi-party-sig/multi-party-ecdsa/cmp/key_recovery/round1.h"
#include "multi-party-sig/multi-party-ecdsa/cmp/key_recovery/round2.h"
#include "multi-party-sig/multi-party-ecdsa/cmp/key_recovery/round3.h"

/**
 * Key recovery protocol for threshold 2-3.
 *
 * Two parties i and j, each holding its key share, compute the key share of a third party k. Each of them outputs a
 * partial share x_ki_, and the key share of k is the sum of the two partial shares.
 *
 * The protocol does not take the public key as input. When it finishes, X_ is the public key derived from the local
 * key share and the public share reported by the remote party, and X_k_ is the public share of k derived from the
 * partial shares. Before x_ki_ or X_k_ is used, the caller must check that X_ equals the known public key. k must
 * check that the sum of the partial shares it receives matches its public share.
 *
 * As in any 2-of-3 scheme, k must not collude with i or j.
 */

namespace safeheron {
namespace multi_party_ecdsa {
namespace cmp {
namespace key_recovery {

class Context : public safeheron::mpc_flow::mpc_parallel_v2::MPCContext {
public:
    /**
     * Default constructor
     */
    Context();
    /**
     * Copy constructor
     * @param ctx
     */
    Context(const Context &ctx);
    /**
     * Copy assignment operator
     * @param ctx
     * @return
     */
    Context &operator=(const Context &ctx);
public:
    void BindAllRounds();
     /**
      * Fill up ctx.
      * @param ctx
      * @param curve_type
      * @param x local secret key shard
      * @param i local party index
      * @param j remote party index (no lost key)
      * @param k the recovered party index (lost key)
      * @param local_party_id
      * @param remote_party_id
      * @return
      */
    static bool CreateContext(Context &ctx,
                              safeheron::curve::CurveType curve_type,
                              const safeheron::bignum::BN &x,
                              const safeheron::bignum::BN &i,
                              const safeheron::bignum::BN &j,
                              const safeheron::bignum::BN &k,
                              const std::string &local_party_id,
                              const std::string &remote_party_id);
public:
    safeheron::curve::CurveType curve_type_;

    //local secret key shard
    safeheron::bignum::BN x_i_;

    //partial secret key shard of the recovered party, to be used only after X_ is checked
    safeheron::bignum::BN x_ki_;

    //public key shard of the recovered party, derived by the protocol, to be used only after X_ is checked
    safeheron::curve::CurvePoint X_k_;

    //full public key derived by the protocol, to be checked against the known public key
    safeheron::curve::CurvePoint X_;

    LocalTParty local_party_;
    RemoteTParty remote_party_;

    Round0 round0_;
    Round1 round1_;
    Round2 round2_;
    Round3 round3_;
};

}
}
}
}

#endif //SAFEHERON_MULTI_PARTY_ECDSA_CMP_KEY_RECOVERY_CONTEXT_H

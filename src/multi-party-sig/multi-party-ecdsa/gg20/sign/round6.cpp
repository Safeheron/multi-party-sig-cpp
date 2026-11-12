#include "crypto-suites/crypto-commitment/commitment.h"
#include "crypto-suites/crypto-curve/curve.h"
#include "multi-party-sig/multi-party-ecdsa/gg20/sign/round6.h"
#include "multi-party-sig/multi-party-ecdsa/gg20/sign/context.h"

using std::string;
using std::vector;
using safeheron::bignum::BN;
using safeheron::curve::CurveType;
using safeheron::curve::CurvePoint;
using safeheron::curve::Curve;
using safeheron::sss::Polynomial;
using safeheron::multi_party_ecdsa::gg18::SignKey;
using safeheron::zkp::heg::HEGStatement_V3;
using safeheron::zkp::heg::HEGProof_V3;
using safeheron::zkp::heg::HEGWitness_V3;

static BN POW2_256 = BN(1) << 256;

namespace safeheron {
namespace multi_party_ecdsa{
namespace gg20{
namespace sign{

void Round6::Init() {
    Context *ctx = dynamic_cast<Context *>(this->get_mpc_context());
    for (int i = 0; i < ctx->get_total_parties() - 1; ++i) {
        bc_message_arr_.emplace_back();
    }
}

bool Round6::ParseMsg(const std::string &p2p_msg, const std::string &bc_msg, const std::string &party_id) {
    Context *ctx = dynamic_cast<Context *>(this->get_mpc_context());
    const SignKey &sign_key = ctx->sign_key_;

    const Curve * curv = GetCurveParam(sign_key.X_.GetCurveType());

    int pos = sign_key.get_remote_party_pos(party_id);
    if (pos == -1) {
        ctx->PushErrorCode(1, __FILE__, __LINE__, __FUNCTION__, "Invalid party ID!");
        return false;
    }

    bool ok = bc_message_arr_[pos].FromBase64(bc_msg);
    if (!ok) {
        ctx->PushErrorCode(1, __FILE__, __LINE__, __FUNCTION__, "Failed to deserialize from base64!");
        return false;
    }

    return true;
}

bool Round6::ReceiveVerify(const std::string &party_id) {
    Context *ctx = dynamic_cast<Context *>(this->get_mpc_context());
    const SignKey &sign_key = ctx->sign_key_;

    const CurveType curve_type = sign_key.X_.GetCurveType();
    const Curve * curv = GetCurveParam(curve_type);

    int pos = sign_key.get_remote_party_pos(party_id);
    if (pos == -1) {
        ctx->PushErrorCode(1, __FILE__, __LINE__, __FUNCTION__, "Invalid party ID!");
        return false;
    }

    // Check that every point in the message is on the curve of this session.
    bool ok = bc_message_arr_[pos].S_.GetCurveType() == curve_type &&
              bc_message_arr_[pos].heg_proof_.Alpha_.GetCurveType() == curve_type &&
              bc_message_arr_[pos].heg_proof_.Beta_.GetCurveType() == curve_type;
    if (!ok) {
        ctx->PushErrorCode(1, __FILE__, __LINE__, __FUNCTION__,
                           "Point in message from party " + party_id + " is not on the curve of this session");
        return false;
    }

    HEGStatement_V3 statement(ctx->remote_parties_[pos].T_, curv->g, ctx->remote_parties_[pos].H_, bc_message_arr_[pos].S_, ctx->R_, curv->n);
    bc_message_arr_[pos].heg_proof_.SetSalt(ctx->remote_parties_[pos].proof_salt_);
    ok = bc_message_arr_[pos].heg_proof_.Verify(statement);
    if (!ok) {
        ctx->PushErrorCode(1, __FILE__, __LINE__, __FUNCTION__, "Failed to verify heg proof!");
        return false;
    }

    ctx->remote_parties_[pos].S_ = bc_message_arr_[pos].S_;

    return true;
}

bool Round6::ComputeVerify() {
    Context *ctx = dynamic_cast<Context *>(this->get_mpc_context());
    const SignKey &sign_key = ctx->sign_key_;

    // The S_i of all parties must add up to the public key before the signature share is sent.
    CurvePoint sum = ctx->local_party_.S_;
    for (size_t i = 0; i < ctx->remote_parties_.size(); ++i) {
        sum += ctx->remote_parties_[i].S_;
    }
    if (sum != sign_key.X_) {
        ctx->PushErrorCode(1, __FILE__, __LINE__, __FUNCTION__, "Failed: X != Prod(Si)!");
        return false;
    }

    return true;
}

bool Round6::MakeMessage(std::vector<std::string> &out_p2p_msg_arr, std::string &out_bc_msg,
                             std::vector<std::string> &out_des_arr) const {
    Context *ctx = dynamic_cast<Context *>(this->get_mpc_context());
    const SignKey &sign_key = ctx->sign_key_;

    out_p2p_msg_arr.clear();
    out_bc_msg.clear();
    out_des_arr.clear();

    for (size_t i = 0; i < ctx->remote_parties_.size(); ++i) {
        out_des_arr.push_back(sign_key.remote_parties_[i].party_id_);
    }

    Round6BCMessage bc_message;
    bc_message.si_ = ctx->local_party_.sig_share_;
    bool ok = bc_message.ToBase64(out_bc_msg);
    if (!ok) {
        ctx->PushErrorCode(1, __FILE__, __LINE__, __FUNCTION__, "Failed in bc_message.ToBase64(out_bc_msg)!");
        return false;
    }

    return true;
}

}
}
}
}

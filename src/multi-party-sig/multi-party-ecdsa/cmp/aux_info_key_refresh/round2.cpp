#include <cstdio>
#include "multi-party-sig/multi-party-ecdsa/common/paillier_modulus.h"
#include "crypto-suites/crypto-commitment/commitment.h"
#include "crypto-suites/crypto-hash/safe_hash256.h"
#include "crypto-suites/crypto-encode/hex.h"
#include "multi-party-sig/multi-party-ecdsa/cmp/aux_info_key_refresh/context.h"
#include "multi-party-sig/multi-party-ecdsa/cmp/aux_info_key_refresh/round2.h"

using std::string;
using safeheron::hash::CSafeHash256;
using safeheron::bignum::BN;
using safeheron::curve::CurveType;
using safeheron::curve::Curve;
using safeheron::zkp::pail::PailProof;

namespace safeheron {
namespace multi_party_ecdsa{
namespace cmp{
namespace aux_info_key_refresh {

void Round2::Init() {
    Context *ctx = dynamic_cast<Context *>(this->get_mpc_context());
    for (int i = 0; i < ctx->get_total_parties() - 1; ++i) {
        bc_message_arr_.emplace_back();
    }
}

bool Round2::ParseMsg(const std::string &p2p_msg, const std::string &bc_msg, const std::string &party_id) {
    Context *ctx = dynamic_cast<Context *>(this->get_mpc_context());
    SignKey &sign_key = ctx->sign_key_;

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

bool Round2::ReceiveVerify(const std::string &party_id) {
    Context *ctx = dynamic_cast<Context *>(this->get_mpc_context());
    SignKey &sign_key = ctx->sign_key_;
    bool ok = true;
    const Curve * curv = ctx->GetCurrentCurve();

    int pos = sign_key.get_remote_party_pos(party_id);
    if (pos == -1) {
        ctx->PushErrorCode(1, __FILE__, __LINE__, __FUNCTION__, "Invalid party ID!");
        return false;
    }

    // Check the bit length of the moduli in the message before any work on them.
    ok = bc_message_arr_[pos].N_.BitLength() <= MAX_PAILLIER_MODULUS_BITS;
    if (!ok) {
        ctx->PushErrorCode(1, __FILE__, __LINE__, __FUNCTION__,
                           "Modulus in message from party " + party_id + " is longer than " +
                           std::to_string(MAX_PAILLIER_MODULUS_BITS) + " bits");
        return false;
    }

    ok = compare_bytes(ctx->ssid_, bc_message_arr_[pos].ssid_) == 0;
    if(!ok){
        ctx->PushErrorCode(1, __FILE__, __LINE__, __FUNCTION__, "Failed in compare_bytes(ctx->ssid_, bc_message_arr_[pos].ssid_) == 0");
        return false;
    }

    // Check that every point in the message is on the curve of this session.
    const CurveType curve_type = ctx->GetCurrentCurveType();
    ok = bc_message_arr_[pos].Y_.GetCurveType() == curve_type &&
         bc_message_arr_[pos].B_.GetCurveType() == curve_type;
    for (const auto &item : bc_message_arr_[pos].map_party_id_X_) {
        ok = ok && item.second.GetCurveType() == curve_type;
    }
    for (const auto &c_m : bc_message_arr_[pos].c_) {
        ok = ok && c_m.GetCurveType() == curve_type;
    }
    for (const auto &item : bc_message_arr_[pos].map_party_id_A_) {
        ok = ok && item.second.GetCurveType() == curve_type;
    }
    if (!ok) {
        ctx->PushErrorCode(1, __FILE__, __LINE__, __FUNCTION__,
                           "Point in message from party " + party_id + " is not on the curve of this session");
        return false;
    }

    // check rho
    ok = (bc_message_arr_[pos].rho_.size() == CSafeHash256::OUTPUT_SIZE);
    if (!ok) {
        ctx->PushErrorCode(1, __FILE__, __LINE__, __FUNCTION__,
                           "(bc_message_arr_[pos].rho_.size() == CSHA256::OUTPUT_SIZE)");
        return false;
    }

    // Verify DLN Proof (N, s, t)
    bc_message_arr_[pos].psi_tilde_.SetSalt(ctx->remote_parties_[pos].ssid_index_);
    ok = bc_message_arr_[pos].psi_tilde_.Verify(bc_message_arr_[pos].N_, bc_message_arr_[pos].s_, bc_message_arr_[pos].t_);
    if (!ok) {
        ctx->PushErrorCode(1, __FILE__, __LINE__, __FUNCTION__, "ok = message_arr_[pos].psi_tilde_.Verify(message_arr_[pos].N_, message_arr_[pos].s_, message_arr_[pos].t_);");
        return false;
    }

    // Verify V = H( ssid || i || X_arr || A_arr || Y || B || N || s || t || psi_tilde || rho || flag_update_minimal_key || u )
    uint8_t digest[CSafeHash256::OUTPUT_SIZE];
    CSafeHash256 sha256;
    string buf;
    // sid
    sha256.Write(reinterpret_cast<const unsigned char *>(bc_message_arr_[pos].ssid_.c_str()), bc_message_arr_[pos].ssid_.size());
    // index
    bc_message_arr_[pos].index_.ToBytesBE(buf);
    sha256.Write(reinterpret_cast<const unsigned char *>(buf.c_str()), buf.size());
    // X
    for(const auto &item: bc_message_arr_[pos].map_party_id_X_){
        item.second.EncodeFull(buf);
        sha256.Write(reinterpret_cast<const unsigned char *>(buf.c_str()), buf.size());
    }
    // c
    for(size_t i = 0; i < bc_message_arr_[pos].c_.size(); ++i){
        bc_message_arr_[pos].c_[i].EncodeFull(buf);
        sha256.Write(reinterpret_cast<const unsigned char *>(buf.c_str()), buf.size());
    }
    // A
    for(const auto &item: bc_message_arr_[pos].map_party_id_A_){
        item.second.EncodeFull(buf);
        sha256.Write(reinterpret_cast<const unsigned char *>(buf.c_str()), buf.size());
    }
    // Y
    bc_message_arr_[pos].Y_.EncodeFull(buf);
    sha256.Write(reinterpret_cast<const unsigned char *>(buf.c_str()), buf.size());
    // B
    bc_message_arr_[pos].B_.EncodeFull(buf);
    sha256.Write(reinterpret_cast<const unsigned char *>(buf.c_str()), buf.size());
    // N
    bc_message_arr_[pos].N_.ToBytesBE(buf);
    sha256.Write(reinterpret_cast<const unsigned char *>(buf.c_str()), buf.size());
    // s
    bc_message_arr_[pos].s_.ToBytesBE(buf);
    sha256.Write(reinterpret_cast<const unsigned char *>(buf.c_str()), buf.size());
    // t
    bc_message_arr_[pos].t_.ToBytesBE(buf);
    sha256.Write(reinterpret_cast<const unsigned char *>(buf.c_str()), buf.size());
    // psi_tilde
    for(size_t i = 0; i < ctx->local_party_.psi_tilde_.dln_proof_1_.alpha_arr_.size(); ++i){
        bc_message_arr_[pos].psi_tilde_.dln_proof_1_.alpha_arr_[i].ToBytesBE(buf);
        sha256.Write(reinterpret_cast<const unsigned char *>(buf.c_str()), buf.size());
        bc_message_arr_[pos].psi_tilde_.dln_proof_1_.t_arr_[i].ToBytesBE(buf);
        sha256.Write(reinterpret_cast<const unsigned char *>(buf.c_str()), buf.size());
    }
    for(size_t i = 0; i < ctx->local_party_.psi_tilde_.dln_proof_2_.alpha_arr_.size(); ++i){
        bc_message_arr_[pos].psi_tilde_.dln_proof_2_.alpha_arr_[i].ToBytesBE(buf);
        sha256.Write(reinterpret_cast<const unsigned char *>(buf.c_str()), buf.size());
        bc_message_arr_[pos].psi_tilde_.dln_proof_2_.t_arr_[i].ToBytesBE(buf);
        sha256.Write(reinterpret_cast<const unsigned char *>(buf.c_str()), buf.size());
    }
    // rho
    sha256.Write(reinterpret_cast<const unsigned char *>(bc_message_arr_[pos].rho_.c_str()), bc_message_arr_[pos].rho_.size());
    //flag_update_minimal_key
    if (ctx->flag_update_minimal_key_) {
        std::string bool_str = "true";
        sha256.Write(reinterpret_cast<const unsigned char *>(bool_str.c_str()), bool_str.size());
    } else {
        std::string bool_str = "false";
        sha256.Write(reinterpret_cast<const unsigned char *>(bool_str.c_str()), bool_str.size());
    }
    // u
    sha256.Write(reinterpret_cast<const unsigned char *>(bc_message_arr_[pos].u_.c_str()), bc_message_arr_[pos].u_.size());
    sha256.Finalize(digest);

    // check Commitment
    ok = (ctx->remote_parties_[pos].V_.size() == CSafeHash256::OUTPUT_SIZE) && (0 == memcmp(ctx->remote_parties_[pos].V_.c_str(), digest, CSafeHash256::OUTPUT_SIZE));
    if (!ok) {
        ctx->PushErrorCode(1, __FILE__, __LINE__, __FUNCTION__, "ok = (ctx->local_party_.V_.size() == CSHA256::OUTPUT_SIZE) && (0 == memcmp(ctx->local_party_.V_.c_str(), digest, CSHA256::OUTPUT_SIZE))!");
        return false;
    }

    // The commitment must have exactly `threshold` coefficients, namely the dealt polynomial has degree t-1.
    ok = bc_message_arr_[pos].c_.size() == sign_key.threshold_;
    if (!ok) {
        ctx->PushErrorCode(1, __FILE__, __LINE__, __FUNCTION__,
                           "Feldman commitment from party " + party_id + " has " +
                           std::to_string(bc_message_arr_[pos].c_.size()) + " coefficients, expected " +
                           std::to_string(sign_key.threshold_));
        return false;
    }

    // A key refresh shares 0, so the commitment must commit to 0: c_[0] must be the identity element.
    ok = !bc_message_arr_[pos].c_.empty() && bc_message_arr_[pos].c_[0].IsInfinity();
    if (!ok) {
        ctx->PushErrorCode(1, __FILE__, __LINE__, __FUNCTION__,
                           "Feldman commitment from party " + party_id +
                           " does not commit to 0: c_[0] is not the identity element");
        return false;
    }

    // Check the public share of every party against the Feldman commitment, rather than trusting the claimed map:
    //   X_jk == Sum_m{c_m * index_k^m}
    // The local party is included: its secret share is checked against the commitment only in round 3.
    const auto verify_public_share = [&](const std::string &share_party_id, const BN &share_index) -> bool {
        if (VerifyPublicShareAgainstCommitment(bc_message_arr_[pos].map_party_id_X_, bc_message_arr_[pos].c_,
                                               sign_key.threshold_, share_party_id, share_index, curv)) {
            return true;
        }
        ctx->PushErrorCode(1, __FILE__, __LINE__, __FUNCTION__,
                           "Missing or inconsistent public share of party " + share_party_id +
                           " in map_party_id_X_ from party " + party_id + ": X_jk != Sum_m{c_m * index_k^m}");
        return false;
    };
    if (!verify_public_share(sign_key.local_party_.party_id_, sign_key.local_party_.index_)) return false;
    for (const auto &remote_party : sign_key.remote_parties_) {
        if (!verify_public_share(remote_party.party_id_, remote_party.index_)) return false;
    }

    // Round 3 checks the proof psi_ij against the commitment A the sender made for the local party.
    ok = bc_message_arr_[pos].map_party_id_A_.count(sign_key.local_party_.party_id_) == 1;
    if (!ok) {
        ctx->PushErrorCode(1, __FILE__, __LINE__, __FUNCTION__,
                           "map_party_id_A_ from party " + party_id + " has no entry for the local party " +
                           sign_key.local_party_.party_id_);
        return false;
    }

    // Save( X, A, Y, B, N, s, t, rho, u)
    ctx->remote_parties_[pos].map_party_id_X_ = bc_message_arr_[pos].map_party_id_X_;
    ctx->remote_parties_[pos].map_remote_party_id_A_ = bc_message_arr_[pos].map_party_id_A_;
    ctx->remote_parties_[pos].c_ = bc_message_arr_[pos].c_;
    ctx->remote_parties_[pos].B_ = bc_message_arr_[pos].B_;
    ctx->remote_parties_[pos].rho_ = bc_message_arr_[pos].rho_;
    ctx->remote_parties_[pos].u_ = bc_message_arr_[pos].u_;

    sign_key.remote_parties_[pos].Y_ = bc_message_arr_[pos].Y_;
    sign_key.remote_parties_[pos].N_ = bc_message_arr_[pos].N_;
    sign_key.remote_parties_[pos].s_ = bc_message_arr_[pos].s_;
    sign_key.remote_parties_[pos].t_ = bc_message_arr_[pos].t_;

    return true;
}

bool Round2::ComputeVerify() {
    Context *ctx = dynamic_cast<Context *>(this->get_mpc_context());
    SignKey &sign_key = ctx->sign_key_;
    bool ok = true;
    const curve::Curve *curv = ctx->GetCurrentCurve();

    string rho = ctx->local_party_.rho_;
    for (size_t i = 0; i < ctx->remote_parties_.size(); ++i) {
        for (size_t k = 0; k < CSafeHash256::OUTPUT_SIZE; ++k) {
            rho[k] ^= ctx->remote_parties_[i].rho_[k];
        }
    }
    ctx->rho_ = rho;

    ctx->ComputeSSID_Rho_Index();

    // Paillier Blum Modulus Proof
    ctx->local_party_.psi_.SetSalt(ctx->local_party_.sid_rho_index_);
    ctx->local_party_.psi_.Prove(sign_key.local_party_.N_,
                                 sign_key.local_party_.p_,
                                 sign_key.local_party_.q_);

    // No small factor proof
    for(size_t j = 0; j < sign_key.remote_parties_.size(); ++j){
        safeheron::zkp::no_small_factor_proof::NoSmallFactorSetUp set_up(sign_key.remote_parties_[j].N_,
                                                                         sign_key.remote_parties_[j].s_,
                                                                         sign_key.remote_parties_[j].t_);
        safeheron::zkp::no_small_factor_proof::NoSmallFactorStatement statement(sign_key.local_party_.N_, 256, 512);
        safeheron::zkp::no_small_factor_proof::NoSmallFactorWitness witness(sign_key.local_party_.p_, sign_key.local_party_.q_);
        ctx->remote_parties_[j].phi_.SetSalt(ctx->local_party_.sid_rho_index_);
        ctx->remote_parties_[j].phi_.Prove(set_up, statement, witness);
    }

    // C = Enc(x) for every remote party
    // DlogProof for x
    for(size_t j = 0; j < sign_key.remote_parties_.size(); ++j){
        safeheron::pail::PailPubKey pail_pub(sign_key.remote_parties_[j].N_, sign_key.remote_parties_[j].N_ + 1);
        BN &tau = ctx->local_party_.map_remote_party_id_tau_[sign_key.remote_parties_[j].party_id_];
        BN &x = ctx->local_party_.map_party_id_x_[sign_key.remote_parties_[j].party_id_];

        ctx->remote_parties_[j].C_ = pail_pub.Encrypt(x);
        ctx->remote_parties_[j].psi_.SetSalt(ctx->local_party_.sid_rho_index_);
        ctx->remote_parties_[j].psi_.ProveWithREx(x, tau, ctx->GetCurrentCurveType());
    }

    // Schnorr Proof
    ctx->local_party_.pi_.SetSalt(ctx->local_party_.sid_rho_index_);
    ctx->local_party_.pi_.ProveWithREx(ctx->local_party_.y_, ctx->local_party_.tau_, ctx->GetCurrentCurveType());

    return true;
}

bool Round2::MakeMessage(std::vector<std::string> &out_p2p_msg_arr, std::string &out_bc_msg,
                             std::vector<std::string> &out_des_arr) const {
    Context *ctx = dynamic_cast<Context *>(this->get_mpc_context());
    SignKey &sign_key = ctx->sign_key_;

    out_p2p_msg_arr.clear();
    out_bc_msg.clear();
    out_des_arr.clear();

    for (size_t j = 0; j < ctx->remote_parties_.size(); ++j) {
        out_des_arr.push_back(sign_key.remote_parties_[j].party_id_);
    }

    for (size_t j = 0; j < ctx->remote_parties_.size(); ++j) {
        Round2P2PMessage p2p_message;
        p2p_message.ssid_ = ctx->ssid_;
        p2p_message.index_ = sign_key.local_party_.index_;
        p2p_message.psi_ = ctx->local_party_.psi_;
        p2p_message.phi_ij_ = ctx->remote_parties_[j].phi_;
        p2p_message.pi_ = ctx->local_party_.pi_;
        p2p_message.C_ = ctx->remote_parties_[j].C_;
        p2p_message.psi_ij_ = ctx->remote_parties_[j].psi_;
        string base64;
        bool ok = p2p_message.ToBase64(base64);
        if (!ok) {
            ctx->PushErrorCode(1, __FILE__, __LINE__, __FUNCTION__, "Failed to encode to base64!");
            return false;
        }
        out_p2p_msg_arr.push_back(base64);
    }

    return true;
}

}
}
}
}

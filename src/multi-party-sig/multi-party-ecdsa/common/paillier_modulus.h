#ifndef SAFEHERON_MULTI_PARTY_ECDSA_COMMON_PAILLIER_MODULUS_H
#define SAFEHERON_MULTI_PARTY_ECDSA_COMMON_PAILLIER_MODULUS_H

#include <cstddef>

namespace safeheron {
namespace multi_party_ecdsa {

// Largest bit length accepted for the Paillier modulus N and the ring-Pedersen modulus N_tilde of another party. The
// parties of this library use 2048-bit moduli; crypto-suites can generate Paillier moduli of up to 4096 bits.
const size_t MAX_PAILLIER_MODULUS_BITS = 4096;

// Largest length of the hex string of such a modulus in a message. BN::ToHexStr writes two hex digits per byte, with no
// leading zero byte.
const size_t MAX_PAILLIER_MODULUS_HEX_LEN = MAX_PAILLIER_MODULUS_BITS / 4;

}
}

#endif //SAFEHERON_MULTI_PARTY_ECDSA_COMMON_PAILLIER_MODULUS_H

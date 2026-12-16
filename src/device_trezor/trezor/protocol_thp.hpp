// Copyright (c) 2026, The Monero Project
//
// All rights reserved.
//
// Redistribution and use in source and binary forms, with or without modification, are
// permitted provided that the following conditions are met:
//
// 1. Redistributions of source code must retain the above copyright notice, this list of
//    conditions and the following disclaimer.
//
// 2. Redistributions in binary form must reproduce the above copyright notice, this list
//    of conditions and the following disclaimer in the documentation and/or other
//    materials provided with the distribution.
//
// 3. Neither the name of the copyright holder nor the names of its contributors may be
//    used to endorse or promote products derived from this software without specific
//    prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY
// EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL
// THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
// SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
// PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
// INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
// STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF
// THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
//

#ifndef MONERO_PROTOCOL_THP_H
#define MONERO_PROTOCOL_THP_H

#include <array>
#include <string>
#include <vector>

#include "transport.hpp"
#include "trezor_thp.h"

namespace hw {
namespace trezor {

  /**
   * Detects whether the device uses the Trezor Host Protocol: sends a protocol v1 Cancel
   * message, to which such devices respond with Failure(InvalidProtocol).
   * The transport has to be open and use ProtocolV1.
   */
  bool thp_probe(Transport & transport);

  /**
   * Pairing credential issued by a Trezor, allows connecting without pairing.
   */
  using ThpCredential = trezor_thp::Credential;

  /**
   * Credentials are stored in a file, by default trezor_thp_credentials.txt in the default
   * data directory, overridden by the TREZOR_THP_CREDENTIALS environment variable. One per
   * line: the Trezor's public key, the host's private key and the credential, in hex.
   * The file contains private keys, so it is only readable by the user.
   */
  std::string thp_credentials_path();
  std::vector<ThpCredential> thp_load_credentials(const std::string & path);
  void thp_save_credentials(const std::string & path, const std::vector<ThpCredential> & credentials);
  void thp_wipe_credentials(std::vector<ThpCredential> & credentials);

  /**
   * Trezor Host Protocol, used by Trezor Safe 7. Messages are sent over an encrypted channel,
   * within a session. The host has to pair with the device first, see device_trezor_base.
   */
  class ProtocolThp : public Protocol {
  public:
    /**
     * Allocates a channel on the transport, which has to be open, and performs the handshake.
     * Uses a matching credential, so that the host does not need to pair, see
     * trezor_thp::Channel::needs_pairing().
     */
    ProtocolThp(Transport & transport, const std::vector<ThpCredential> & credentials);
    ~ProtocolThp() override;

    void session_end(Transport & transport) override;
    void write(Transport & transport, const google::protobuf::Message & req) override;
    void read(Transport & transport, std::shared_ptr<google::protobuf::Message> & msg, messages::MessageType * msg_type=nullptr) override;

    trezor_thp::Channel & channel();

    /**
     * Session in which messages are sent. Session 0 is a session without seed, used for pairing
     * and management messages.
     */
    uint8_t session_id() const { return m_session_id; }
    void set_session_id(uint8_t session_id) { m_session_id = session_id; }

    /**
     * A new session identifier, see ThpCreateNewSession.
     */
    uint8_t new_session_id();

  private:
    std::unique_ptr<rust::Box<trezor_thp::Channel>> m_channel;
    uint8_t m_session_id;
    uint8_t m_last_session_id;
  };

}
}

#endif //MONERO_PROTOCOL_THP_H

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

#include "protocol_thp.hpp"

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <mutex>
#include <sstream>

#include <boost/filesystem.hpp>

#ifndef _WIN32
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#include "common/util.h"
#include "memwipe.h"
#include "string_tools.h"
#include "messages/messages-common.pb.h"
#include "messages/messages-management.pb.h"

#undef MONERO_DEFAULT_LOG_CATEGORY
#define MONERO_DEFAULT_LOG_CATEGORY "device.trezor.thp"

namespace hw {
namespace trezor {

namespace {

  const char * const THP_LOG_CATEGORY = "device.trezor.thp";
  const size_t CHUNK_SIZE = 64;
  // Protocol v1 report: "?##", message type (2B) and length (4B).
  const size_t V1_HEADER_SIZE = 9;

  /**
   * Passes log messages of trezor-thp to the Monero log.
   */
  class ThpLogger : public trezor_thp::Logger {
  public:
    void log(trezor_thp::LogLevel level, rust::Str target, rust::Str message) const noexcept override {
      try {
        const std::string text(message);
        switch (level) {
          case trezor_thp::LogLevel::Error:
            MCERROR(THP_LOG_CATEGORY, text);
            break;
          case trezor_thp::LogLevel::Warn:
            MCWARNING(THP_LOG_CATEGORY, text);
            break;
          case trezor_thp::LogLevel::Info:
            MCINFO(THP_LOG_CATEGORY, text);
            break;
          case trezor_thp::LogLevel::Debug:
            MCDEBUG(THP_LOG_CATEGORY, text);
            break;
          default:
            MCTRACE(THP_LOG_CATEGORY, text);
            break;
        }
      } catch (...) {
      }
    }
  };

  void install_logger() {
    static std::once_flag once;
    std::call_once(once, [] {
      trezor_thp::set_logger(std::make_unique<ThpLogger>(), trezor_thp::LogLevel::Trace);
    });
  }

  /**
   * Sends and receives THP packets as chunks of the transport.
   */
  class TransportLink : public trezor_thp::Link {
  public:
    explicit TransportLink(Transport & transport): m_transport(transport) {}

    void write_packet(rust::Slice<const uint8_t> packet) override {
      m_transport.write_chunk(packet.data(), packet.size());
    }

    size_t read_packet(rust::Slice<uint8_t> buffer, uint32_t timeout_ms) override {
      return m_transport.read_chunk_timeout(buffer.data(), buffer.size(), std::chrono::milliseconds(timeout_ms));
    }

  private:
    Transport & m_transport;
  };

  rust::Slice<const uint8_t> as_slice(const std::string & data) {
    return rust::Slice<const uint8_t>(reinterpret_cast<const uint8_t *>(data.data()), data.size());
  }

  template<size_t N>
  bool parse_hex_array(const std::string & hex, std::array<uint8_t, N> & out) {
    std::string bytes;
    if (!epee::string_tools::parse_hexstr_to_binbuff(hex, bytes) || bytes.size() != N) {
      return false;
    }
    std::copy(bytes.begin(), bytes.end(), out.begin());
    memwipe(&bytes[0], bytes.size());
    return true;
  }

  rust::Vec<uint8_t> to_rust_vec(const std::string & data) {
    rust::Vec<uint8_t> vec;
    vec.reserve(data.size());
    for (char byte : data) {
      vec.push_back(static_cast<uint8_t>(byte));
    }
    return vec;
  }

  template<size_t N>
  std::string to_hex(const std::array<uint8_t, N> & data) {
    return epee::string_tools::buff_to_hex_nodelimer(std::string(data.begin(), data.end()));
  }

  /**
   * Converts errors of trezor-thp to Monero exceptions.
   */
  [[noreturn]] void throw_thp_error(const rust::Error & e) {
    throw exc::CommunicationException(std::string("Trezor Host Protocol: ") + e.what());
  }

}

  bool thp_probe(Transport & transport) {
    std::array<uint8_t, CHUNK_SIZE> chunk{};
    // Discard stale chunks, e.g. retransmissions of a previous connection.
    for (int i = 0; i < 100; i++) {
      if (transport.read_chunk_timeout(chunk.data(), chunk.size(), std::chrono::milliseconds(10)) == 0) {
        break;
      }
    }

    transport.write(messages::management::Cancel());

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    std::string payload;
    uint32_t payload_len = 0;
    bool failure = false;
    while (true) {
      const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now());
      if (remaining.count() <= 0) {
        throw exc::CommunicationException("Trezor did not respond to the protocol probe");
      }
      if (transport.read_chunk_timeout(chunk.data(), chunk.size(), remaining) == 0) {
        continue;
      }

      if (!failure) {
        if (std::memcmp(chunk.data(), "?##", 3) != 0) {
          MDEBUG("Ignoring unexpected chunk during the protocol probe");
          continue;
        }
        const uint16_t type = (chunk[3] << 8) | chunk[4];
        payload_len = (uint32_t(chunk[5]) << 24) | (uint32_t(chunk[6]) << 16) | (uint32_t(chunk[7]) << 8) | chunk[8];
        if (type != messages::MessageType_Failure || payload_len > 1024) {
          // E.g. a late response to a request of a previous connection.
          MDEBUG("Ignoring message type " << type << " during the protocol probe");
          continue;
        }
        failure = true;
        payload.assign(chunk.begin() + V1_HEADER_SIZE, chunk.end());
      } else if (chunk[0] == '?') {
        payload.append(chunk.begin() + 1, chunk.end());
      } else {
        MDEBUG("Ignoring unexpected chunk during the protocol probe");
        continue;
      }

      if (payload.size() >= payload_len) {
        messages::common::Failure msg;
        const bool thp = msg.ParseFromArray(payload.data(), payload_len)
            && msg.code() == messages::common::Failure_FailureType_Failure_InvalidProtocol;
        MDEBUG("Protocol probe: the device uses " << (thp ? "the Trezor Host Protocol" : "protocol v1"));
        return thp;
      }
    }
  }

  std::string thp_credentials_path() {
    const char * env = std::getenv("TREZOR_THP_CREDENTIALS");
    if (env && *env) {
      return env;
    }
    return (boost::filesystem::path(tools::get_default_data_dir()) / "trezor_thp_credentials.txt").string();
  }

  std::vector<ThpCredential> thp_load_credentials(const std::string & path) {
    std::vector<ThpCredential> credentials;
    std::ifstream file(path);
    std::string line;
    while (std::getline(file, line)) {
      std::istringstream fields(line);
      std::string pubkey, privkey, credential;
      if (!(fields >> pubkey >> privkey >> credential)) {
        continue;
      }
      ThpCredential c;
      std::string credential_bytes;
      if (!parse_hex_array(pubkey, c.trezor_static_pubkey) || !parse_hex_array(privkey, c.host_static_privkey)
          || !epee::string_tools::parse_hexstr_to_binbuff(credential, credential_bytes)) {
        MWARNING("Ignoring an invalid line in " << path);
        continue;
      }
      memwipe(&privkey[0], privkey.size());
      c.credential = to_rust_vec(credential_bytes);
      credentials.push_back(std::move(c));
    }
    MDEBUG("Loaded " << credentials.size() << " THP credentials from " << path);
    return credentials;
  }

  void thp_save_credentials(const std::string & path, const std::vector<ThpCredential> & credentials) {
    std::string contents;
    for (const auto & c : credentials) {
      contents += to_hex(c.trezor_static_pubkey) + " " + to_hex(c.host_static_privkey) + " "
          + epee::string_tools::buff_to_hex_nodelimer(std::string(c.credential.begin(), c.credential.end())) + "\n";
    }
    const epee::scope_guard data_cleaner([&]() {
      if (!contents.empty())
        memwipe(&contents[0], contents.size());
    });

    const boost::filesystem::path file_path(path);
    if (file_path.has_parent_path()) {
      tools::create_directories_if_necessary(file_path.parent_path().string());
    }
    const std::string temp_path = path + ".tmp";
    boost::system::error_code ec;
    boost::filesystem::remove(temp_path, ec);
#ifdef _WIN32
    {
      std::ofstream file(temp_path, std::ios::binary | std::ios::trunc);
      file << contents;
      if (!file.good()) {
        throw exc::TrezorException("Could not write " + temp_path);
      }
    }
#else
    // The file contains private keys, only the user may read it.
    const int fd = ::open(temp_path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, S_IRUSR | S_IWUSR);
    if (fd < 0) {
      throw exc::TrezorException("Could not create " + temp_path);
    }
    const ssize_t written = ::write(fd, contents.data(), contents.size());
    const int closed = ::close(fd);
    if (written != static_cast<ssize_t>(contents.size()) || closed != 0) {
      throw exc::TrezorException("Could not write " + temp_path);
    }
#endif
    boost::filesystem::rename(temp_path, file_path, ec);
    if (ec) {
      throw exc::TrezorException("Could not write " + path + ": " + ec.message());
    }
  }

  void thp_wipe_credentials(std::vector<ThpCredential> & credentials) {
    for (auto & c : credentials) {
      memwipe(c.host_static_privkey.data(), c.host_static_privkey.size());
    }
  }

  ProtocolThp::ProtocolThp(Transport & transport, const std::vector<ThpCredential> & credentials)
      : m_session_id(0), m_last_session_id(0) {
    install_logger();
    try {
      MINFO("Connecting to the Trezor, it may need to be unlocked");
      auto channel = trezor_thp::Channel::open(std::make_unique<TransportLink>(transport),
                                               rust::Slice<const ThpCredential>(credentials.data(), credentials.size()),
                                               trezor_thp::default_config());
      MDEBUG("THP channel " << channel->channel_id() << " opened");
      m_channel = std::make_unique<rust::Box<trezor_thp::Channel>>(std::move(channel));
    } catch (const rust::Error & e) {
      throw_thp_error(e);
    }
  }

  ProtocolThp::~ProtocolThp() = default;

  trezor_thp::Channel & ProtocolThp::channel() {
    if (!m_channel) {
      throw exc::NotConnectedException("THP channel is closed");
    }
    return **m_channel;
  }

  uint8_t ProtocolThp::new_session_id() {
    m_last_session_id = m_last_session_id % 255 + 1;
    return m_last_session_id;
  }

  void ProtocolThp::session_end(Transport & transport) {
    // The channel uses the transport, which is being closed.
    m_channel.reset();
  }

  void ProtocolThp::write(Transport & transport, const google::protobuf::Message & req) {
    const auto message_type = MessageMapper::get_message_wire_number(req);
    std::string payload;
    if (!req.SerializeToString(&payload)) {
      throw exc::EncodingException("Message serialization error");
    }
    const epee::scope_guard data_cleaner([&]() {
      if (!payload.empty())
        memwipe(&payload[0], payload.size());
    });
    try {
      channel().write(m_session_id, static_cast<uint16_t>(message_type), as_slice(payload));
    } catch (const rust::Error & e) {
      throw_thp_error(e);
    }
  }

  void ProtocolThp::read(Transport & transport, std::shared_ptr<google::protobuf::Message> & msg, messages::MessageType * msg_type) {
    trezor_thp::Message message;
    try {
      // Returns false after a timeout, keep waiting, the device may be waiting for the user.
      while (!channel().read(message)) {
      }
    } catch (const rust::Error & e) {
      throw_thp_error(e);
    }
    const epee::scope_guard data_cleaner([&]() {
      if (!message.payload.empty())
        memwipe(message.payload.data(), message.payload.size());
    });
    if (message.session_id != m_session_id) {
      MWARNING("Received a message for session " << int(message.session_id) << ", expected " << int(m_session_id));
    }

    std::shared_ptr<google::protobuf::Message> msg_wrap(MessageMapper::get_message(message.message_type));
    if (!msg_wrap->ParseFromArray(message.payload.data(), message.payload.size())) {
      throw exc::CommunicationException("Message could not be parsed");
    }
    if (msg_type) {
      *msg_type = static_cast<messages::MessageType>(message.message_type);
    }
    msg = msg_wrap;
  }

}
}

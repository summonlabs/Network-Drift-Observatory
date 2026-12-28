// Promises of the publisher: an answer belongs to the frame it answers.
#include <chrono>
#include <thread>

#include "contract/rig.hpp"
#include "summon/network_drift_observatory/client.hpp"

using namespace contract;

namespace {

struct Frame {
  ndo::FrameHeader header;
  std::string payload;
};

// A server that takes one session and says what the case tells it to.
class Peer {
 public:
  explicit Peer(const std::function<void(Peer&)>& conversation) {
    auto bound = ndo::Listener::Bind("127.0.0.1", 0, 1);
    NDO_CHECK(bound.ok());
    listener_ = std::move(bound.value());
    port = listener_.local_port();
    thread_ = std::thread([this, conversation] {
      if (!listener_.Accept(socket_).ok()) return;
      static_cast<void>(Read());   // the greeting
      ndo::HelloAckPayload greeting;
      greeting.accepted = true;
      Send(ndo::FrameType::HelloAck, ndo::EncodeHelloAck(greeting));
      conversation(*this);
    });
  }
  ~Peer() {
    thread_.join();
    socket_.Close();
  }
  Frame Read() {
    Frame frame;
    std::vector<std::uint8_t> bytes(ndo::kFrameHeaderBytes);
    if (!socket_.ReceiveExact(bytes.data(), bytes.size()).ok() ||
        !ndo::DecodeFrameHeader(bytes.data(), bytes.size(), ndo::RuntimeLimits{}, frame.header)
             .ok()) {
      return frame;
    }
    bytes.resize(frame.header.payload_bytes);
    static_cast<void>(socket_.ReceiveExact(bytes.data(), bytes.size()));
    frame.payload.assign(bytes.begin(), bytes.end());
    return frame;
  }
  void Send(ndo::FrameType type, const ndo::Value& payload) {
    std::vector<std::uint8_t> frame;
    static_cast<void>(ndo::EncodeFrame(type, 0, 0, ndo::WriteCanonicalJson(payload),
                                       ndo::RuntimeLimits{}, frame));
    static_cast<void>(socket_.SendAll(frame.data(), frame.size()));
  }
  // Acknowledges the snapshot in this frame.
  void Accept(const Frame& frame) {
    ndo::ObservationSnapshot snapshot;
    static_cast<void>(
        ndo::ParseObservationJson(frame.payload, ndo::RuntimeLimits{}, snapshot));
    ndo::AckPayload ack;
    ack.accepted = true;
    ack.sequence = snapshot.sequence;
    ack.snapshot = snapshot.snapshot_id;
    Send(ndo::FrameType::SnapshotAck, ndo::EncodeAck(ack));
  }
  std::uint16_t port{0};

 private:
  ndo::Listener listener_;
  ndo::Socket socket_;
  std::thread thread_;
};

ndo::ClientConfig To(std::uint16_t port) {
  ndo::ClientConfig config;
  config.host = "127.0.0.1";
  config.port = port;
  config.source = Source("collector/a");
  config.epoch = ndo::FabricEpoch::FromValue(1);
  config.incarnation = ndo::Incarnation::FromValue(1);
  config.start_sequence = ndo::SourceSequence::FromValue(1);
  return config;
}

}  // namespace

NDO_TEST(LateAnswerIsNotTakenForTheNextSnapshot) {
  Peer peer([](Peer& self) {
    const Frame first = self.Read();
    std::this_thread::sleep_for(std::chrono::milliseconds(600));
    self.Accept(first);
    static_cast<void>(self.Read());   // the second snapshot, never answered
  });
  auto config = To(peer.port);
  config.io_timeout_millis = 200;
  ndo::ObservationPublisher publisher(config);
  NDO_CHECK_STATUS(publisher.Connect());
  auto one = Seen(1, 1500);
  auto two = Seen(2, 9000);
  ndo::AckPayload ack;
  NDO_CHECK(!publisher.Publish(one, ack).ok());
  std::this_thread::sleep_for(std::chrono::milliseconds(800));
  const auto second = publisher.Publish(two, ack);
  NDO_CHECK(!(second.ok() && ack.accepted));
  publisher.Close();
}

NDO_TEST(AcknowledgementOfAnotherSnapshotIsNotSuccess) {
  Peer peer([](Peer& self) {
    static_cast<void>(self.Read());
    ndo::AckPayload ack;
    ack.accepted = true;
    ack.sequence = ndo::SourceSequence::FromValue(99);
    ack.snapshot = ndo::SnapshotId::Trusted(std::string(64, 'a'));
    self.Send(ndo::FrameType::SnapshotAck, ndo::EncodeAck(ack));
  });
  ndo::ObservationPublisher publisher(To(peer.port));
  NDO_CHECK_STATUS(publisher.Connect());
  auto snapshot = Seen(1, 1500);
  ndo::AckPayload ack;
  const auto status = publisher.Publish(snapshot, ack);
  NDO_CHECK(!(status.ok() && ack.accepted));
}

NDO_TEST(ReasonOfARefusalReachesThePublisher) {
  Peer peer([](Peer& self) {
    static_cast<void>(self.Read());
    self.Send(ndo::FrameType::ErrorFrame,
              ndo::EncodeError(ndo::ReasonCode::WireSessionIdleExpired, "too quiet"));
  });
  ndo::ObservationPublisher publisher(To(peer.port));
  NDO_CHECK_STATUS(publisher.Connect());
  auto snapshot = Seen(1, 1500);
  ndo::AckPayload ack;
  NDO_CHECK_REFUSED(publisher.Publish(snapshot, ack), ndo::ReasonCode::WireSessionIdleExpired);
}

NDO_TEST(RawPayloadIsSentAsItIs) {
  std::string arrived;
  {
    Peer peer([&arrived](Peer& self) {
      const Frame frame = self.Read();
      arrived = frame.payload;
      self.Send(ndo::FrameType::SnapshotAck, ndo::EncodeAck(ndo::AckPayload{}));
    });
    ndo::ObservationPublisher publisher(To(peer.port));
    NDO_CHECK_STATUS(publisher.Connect());
    ndo::AckPayload ack;
    static_cast<void>(publisher.PublishRaw("{\"broken\":", ndo::FrameType::Snapshot, ack));
  }
  NDO_CHECK_EQ(arrived, std::string("{\"broken\":"));
}

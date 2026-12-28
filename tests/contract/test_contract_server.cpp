// Promises of the ingestion server about sources, marks and sessions.
#include "contract/rig.hpp"
#include "summon/network_drift_observatory/client.hpp"
#include "summon/network_drift_observatory/server.hpp"

using namespace contract;

namespace {

struct Station {
  Rig rig;
  ndo::ObservationServer server;
  explicit Station(const Rig::Change& change = {}) : rig(change), server(*rig, Config(rig)) {
    NDO_CHECK_STATUS(server.Start());
  }
  ~Station() { server.Stop(); }
  static ndo::ServerConfig Config(Rig& rig) {
    ndo::ServerConfig config;
    config.bind_address = "127.0.0.1";
    config.port = 0;
    config.limits = rig->limits();
    return config;
  }
  ndo::ClientConfig Client(const std::string& source, std::uint64_t incarnation = 1) {
    ndo::ClientConfig config;
    config.host = "127.0.0.1";
    config.port = server.port();
    config.source = Source(source);
    config.epoch = ndo::FabricEpoch::FromValue(1);
    config.incarnation = ndo::Incarnation::FromValue(incarnation);
    config.start_sequence = ndo::SourceSequence::FromValue(1);
    config.capabilities.asserts_absence = true;
    config.capabilities.complete_coverage = true;
    config.capabilities.evidence = ndo::EvidenceClass::Synthetic;
    return config;
  }
};

}  // namespace

NDO_TEST(RefusedSnapshotSetsNoMark) {
  Station station([](ndo::ObservatoryConfig& config) { config.limits.max_targets = 1; });
  NDO_CHECK_STATUS(station.rig.Commit(Intent(1, "switch/1")));
  ndo::ObservationPublisher publisher(station.Client("collector/a"));
  NDO_CHECK_STATUS(publisher.Connect());
  // The observatory is full, so the first snapshot is refused.
  auto refused = Seen(7, 1500, "switch/2");
  refused.collected_at = ndo::SystemNow();
  ndo::AckPayload ack;
  NDO_CHECK_STATUS(publisher.Publish(refused, ack));
  NDO_CHECK(!ack.accepted);
  auto next = Seen(1, 1500, "switch/1");
  next.collected_at = ndo::SystemNow();
  NDO_CHECK_STATUS(publisher.Publish(next, ack));
  NDO_CHECK(ack.accepted);
}

NDO_TEST(RefusedSourceLeavesNoFenceBehind) {
  Station station([](ndo::ObservatoryConfig& config) { config.limits.max_sources = 1; });
  ndo::ObservationPublisher first(station.Client("collector/a"));
  NDO_CHECK_STATUS(first.Connect());
  ndo::ObservationPublisher second(station.Client("collector/b"));
  NDO_CHECK(!second.Connect().ok());
  NDO_CHECK(station.server.FenceFor(Source("collector/a")).has_value());
  NDO_CHECK(!station.server.FenceFor(Source("collector/b")).has_value());
}

NDO_TEST(HighWaterMarkCountsSessionsAtTheSameTime) {
  Station station;
  ndo::ObservationPublisher first(station.Client("collector/a"));
  ndo::ObservationPublisher second(station.Client("collector/b"));
  NDO_CHECK_STATUS(first.Connect());
  NDO_CHECK_STATUS(second.Connect());
  NDO_CHECK_EQ(station.server.Stats().high_water_sessions, std::uint64_t{2});
}

NDO_TEST(ReplacedIncarnationCannotPublishIntent) {
  Station station;
  ndo::ObservationPublisher old(station.Client("collector/a", 1));
  NDO_CHECK_STATUS(old.Connect());
  ndo::ObservationPublisher fresh(station.Client("collector/a", 2));
  NDO_CHECK_STATUS(fresh.Connect());
  ndo::AckPayload ack;
  NDO_CHECK_STATUS(old.PublishIntent(Intent(), ack));
  NDO_CHECK(!ack.accepted);
  NDO_CHECK_EQ(station.rig->Stats().baselines, std::size_t{0});
  NDO_CHECK_STATUS(fresh.PublishIntent(Intent(), ack));
  NDO_CHECK(ack.accepted);
}

NDO_TEST(TruncatedFrameIsNotCountedAsAnIdleSession) {
  Station station;
  {
    auto socket = ndo::Socket::Connect("127.0.0.1", station.server.port());
    NDO_CHECK(socket.ok());
    const std::uint8_t start[4] = {'N', 'D', 'O', '1'};
    NDO_CHECK_STATUS(socket.value().SendAll(start, sizeof(start)));
    socket.value().ShutdownSend();
    std::uint8_t answer[256];
    std::size_t received = 1;
    while (received != 0 && socket.value().ReceiveSome(answer, sizeof(answer), received).ok()) {
    }
  }
  const auto stats = station.server.Stats();
  NDO_CHECK_EQ(stats.frames_refused, std::uint64_t{1});
  NDO_CHECK_EQ(stats.idle_expired, std::uint64_t{0});
}

NDO_TEST(SessionKeepsTheSourceItGreetedWith) {
  Station station;
  auto socket = ndo::Socket::Connect("127.0.0.1", station.server.port());
  NDO_CHECK(socket.ok());
  ndo::FrameHeader answer;
  for (const char* source : {"collector/a", "collector/b"}) {
    ndo::HelloPayload hello;
    hello.source = Source(source);
    hello.epoch = ndo::FabricEpoch::FromValue(1);
    hello.incarnation = ndo::Incarnation::FromValue(1);
    std::vector<std::uint8_t> frame;
    NDO_CHECK_STATUS(ndo::EncodeFrame(ndo::FrameType::Hello, 0, 1,
                                      ndo::WriteCanonicalJson(ndo::EncodeHello(hello)),
                                      ndo::RuntimeLimits{}, frame));
    NDO_CHECK_STATUS(socket.value().SendAll(frame.data(), frame.size()));
    std::vector<std::uint8_t> bytes(ndo::kFrameHeaderBytes);
    NDO_CHECK_STATUS(socket.value().ReceiveExact(bytes.data(), bytes.size()));
    NDO_CHECK_STATUS(
        ndo::DecodeFrameHeader(bytes.data(), bytes.size(), ndo::RuntimeLimits{}, answer));
    bytes.resize(answer.payload_bytes);
    NDO_CHECK_STATUS(socket.value().ReceiveExact(bytes.data(), bytes.size()));
  }
  NDO_CHECK(answer.type == ndo::FrameType::ErrorFrame);
  NDO_CHECK(!station.server.FenceFor(Source("collector/b")).has_value());
}

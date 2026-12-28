// Promises about strict documents: nothing is dropped on the way in.
#include "contract/rig.hpp"

using namespace contract;

namespace {
const std::string kField = R"({"path":"mtu","value":1500})";
const std::string kOtherField = R"({"path":"mtu","value":9000})";

std::string IntentText(const std::string& objects) {
  return R"({"schema":"ndo/intent-generation/1","target":"switch/1","generation":1,"epoch":1,)"
         R"("authority":"intent-fabric","policy":"policy/default",)"
         R"("authored_at":"2026-01-01T00:00:00Z","objects":[)" + objects + "]}";
}
std::string ObservationText(const std::string& objects) {
  return R"({"schema":"ndo/observation/1","source":"collector/a","epoch":1,"incarnation":1,)"
         R"("sequence":1,"target":"switch/1","collected_at":"2026-01-01T00:00:00Z","objects":[)" +
         objects + "]}";
}
std::string PortWith(const std::string& fields) {
  return R"({"id":"port/1","fields":[)" + fields + "]}";
}
ndo::Status ParseIntent(const std::string& objects) {
  ndo::IntentGenerationDocument document;
  return ndo::ParseIntentJson(IntentText(objects), ndo::RuntimeLimits{}, document);
}
ndo::Status ParseObservation(const std::string& objects) {
  ndo::ObservationSnapshot snapshot;
  return ndo::ParseObservationJson(ObservationText(objects), ndo::RuntimeLimits{}, snapshot);
}
}  // namespace

NDO_TEST(ObjectDeclaredTwiceIsRefused) {
  NDO_CHECK_STATUS(ParseIntent(PortWith(kField)));
  NDO_CHECK_STATUS(ParseObservation(PortWith(kField)));
  const std::string twice = PortWith(kField) + "," + PortWith(kOtherField);
  NDO_CHECK(!ParseIntent(twice).ok());
  NDO_CHECK(!ParseObservation(twice).ok());
}

NDO_TEST(FieldDeclaredTwiceIsRefused) {
  const std::string twice = PortWith(kField + "," + kOtherField);
  NDO_CHECK(!ParseIntent(twice).ok());
  NDO_CHECK(!ParseObservation(twice).ok());
}

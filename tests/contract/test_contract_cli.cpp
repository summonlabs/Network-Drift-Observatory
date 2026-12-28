// Promises of the command line tool.
#include <array>
#include <cstdio>

#include "contract/rig.hpp"

using namespace contract;

namespace {
struct Answer {
  int code = -1;
  std::string text;
};
Answer Run(const std::string& arguments) {
  const std::string line = std::string("\"") + NDO_TEST_CLI + "\" " + arguments + " 2>&1";
  Answer answer;
#if defined(_WIN32)
  std::FILE* pipe = ::_popen(("\"" + line + " < NUL\"").c_str(), "r");
#else
  std::FILE* pipe = ::popen((line + " < /dev/null").c_str(), "r");
#endif
  NDO_CHECK(pipe != nullptr);
  if (pipe == nullptr) return answer;
  std::array<char, 512> buffer{};
  while (std::fgets(buffer.data(), static_cast<int>(buffer.size()), pipe) != nullptr) {
    answer.text += buffer.data();
  }
#if defined(_WIN32)
  answer.code = ::_pclose(pipe);
#else
  answer.code = ::pclose(pipe) >> 8;
#endif
  return answer;
}
}  // namespace

NDO_TEST(PortThatDoesNotExistIsRefused) {
  const Answer answer = Run("serve --port 70000");
  NDO_CHECK_EQ(answer.code, 1);
  NDO_CHECK(answer.text.find("listening") == std::string::npos);
}

NDO_TEST(NumbersAreTakenWholeOrNotAtAll) {
  NDO_CHECK_EQ(Run("query --limit 4").code, 0);
  for (const char* limit : {"4x", "-1", "99999999999999999999"}) {
    NDO_CHECK_EQ(Run(std::string("query --limit ") + limit).code, 1);
  }
  NDO_CHECK_EQ(Run("query --min-age 99999999999").code, 1);
}

NDO_TEST(UsageNamesTheStateFilterTheToolKnows) {
  NDO_CHECK(Run("help --help").text.find("--state-filter") != std::string::npos);
  NDO_CHECK_EQ(Run("query --state-filter resolved").code, 0);
}

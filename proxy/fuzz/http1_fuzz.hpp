#pragma once
// Checks shared by the two Http1Parser fuzz targets.

#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <span>

#include "fuzz_util.hpp"
#include "llmfw/http1_parser.hpp"

namespace llmfw::fuzz {

/// Counts the parser's events, checking that it never delivers more body bytes than
/// it was fed and never completes a message it did not start.
class CheckedEvents final : public Http1Events {
 public:
  explicit CheckedEvents(std::size_t input_size) : input_size_(input_size) {}

  void onHead(const Http1Head& /*head*/) override { ++heads_; }
  void onBody(std::span<const std::uint8_t> bytes) override {
    body_bytes_ += bytes.size();
    require(body_bytes_ <= input_size_);
  }
  void onMessageComplete() override {
    ++completed_;
    require(completed_ <= heads_);
  }

 private:
  std::size_t input_size_;
  std::size_t body_bytes_ = 0;
  std::size_t heads_ = 0;
  std::size_t completed_ = 0;
};

/// Feeds each chunk in turn, then signals EOF, checking the feed contract: kOk consumes
/// the whole chunk, consumption never exceeds it, and after kUpgrade or kError every
/// later feed returns the same status with nothing consumed. With resume_upgrades
/// (request mode), each upgrade is treated as refused by the server and the rest of
/// its chunk is fed again as HTTP.
inline void feedAll(Http1Parser& parser, std::initializer_list<std::span<const std::uint8_t>> chunks,
                    bool resume_upgrades) {
  bool stopped = false;
  FeedStatus stop_status = FeedStatus::kOk;
  for (std::span<const std::uint8_t> chunk : chunks) {
    while (true) {
      const FeedResult result = parser.feed(chunk);
      require(result.consumed <= chunk.size());
      if (stopped) {
        require(result.status == stop_status && result.consumed == 0);
        break;
      }
      if (result.status == FeedStatus::kOk) {
        require(result.consumed == chunk.size());
        break;
      }
      if (result.status == FeedStatus::kUpgrade && resume_upgrades && result.consumed > 0) {
        parser.resumeAfterRejectedUpgrade();
        chunk = chunk.subspan(result.consumed);
        continue;
      }
      stopped = true;
      stop_status = result.status;
      break;
    }
  }
  (void)parser.finish();
}

}  // namespace llmfw::fuzz

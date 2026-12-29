/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include <array>
#include <gtest/gtest.h>
#include <limits>
#include <string>
#include <test_header.h>
#include <vector>

#include "hgm_test_base.h"
#include "hgm_voter.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace Rosen {
namespace {
std::vector<std::string> voters = { "voter1", "voter2" };
}

class DeliverVoteAdditionalTest : public HgmTestBase {
public:
    static void SetUpTestCase()
    {
        HgmTestBase::SetUpTestCase();
    }
    static void TearDownTestCase() {}
    void SetUp() {}
    void TearDown() {}
};

HWTEST_F(DeliverVoteAdditionalTest, RepeatingIdenticalVoteDoesNotDuplicateRecord, Function | SmallTest | Level0)
{
    auto voter = std::make_shared<HgmVoter>(voters);
    VoteInfo voteInfo;
    voteInfo.voterName = "voter1";
    voteInfo.min = 30;
    voteInfo.max = 120;
    voteInfo.pid = 123;

    EXPECT_TRUE(voter->DeliverVote(voteInfo, true));
    EXPECT_FALSE(voter->DeliverVote(voteInfo, true));
    const auto result = voter->ProcessVote();
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result->pid, voteInfo.pid);
    EXPECT_EQ(voter->DeliverVote(voteInfo, false), true);
    EXPECT_FALSE(voter->DeliverVote(voteInfo, false));
}

HWTEST_F(DeliverVoteAdditionalTest, ProcessVoteReturnsNoResultWhenNoVoteIsActive, Function | SmallTest | Level0)
{
    auto voter = std::make_shared<HgmVoter>(voters);

    EXPECT_FALSE(voter->ProcessVote().has_value());
}

HWTEST_F(DeliverVoteAdditionalTest, ProcessVoteCombinesRangesInVoterPriorityOrder, Function | SmallTest | Level0)
{
    auto voter = std::make_shared<HgmVoter>(voters);
    VoteInfo first;
    first.voterName = "voter1";
    first.min = 40;
    first.max = 120;
    first.pid = 101;
    VoteInfo second;
    second.voterName = "voter2";
    second.min = 60;
    second.max = 90;
    second.pid = 202;
    ASSERT_TRUE(voter->DeliverVote(first, true));
    ASSERT_TRUE(voter->DeliverVote(second, true));

    const auto result = voter->ProcessVote();

    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result->min, 60U);
    EXPECT_EQ(result->max, 90U);
    EXPECT_EQ(result->voterName, "voter2");
    EXPECT_EQ(result->pid, 202);
}

HWTEST_F(DeliverVoteAdditionalTest, ProcessVoteStopsAtFixedRange, Function | SmallTest | Level0)
{
    auto voter = std::make_shared<HgmVoter>(voters);
    VoteInfo fixed;
    fixed.voterName = "voter1";
    fixed.min = 60;
    fixed.max = 60;
    fixed.pid = 101;
    VoteInfo lowerPriority;
    lowerPriority.voterName = "voter2";
    lowerPriority.min = 90;
    lowerPriority.max = 90;
    lowerPriority.pid = 202;
    ASSERT_TRUE(voter->DeliverVote(fixed, true));
    ASSERT_TRUE(voter->DeliverVote(lowerPriority, true));

    const auto result = voter->ProcessVote();

    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result->min, 60U);
    EXPECT_EQ(result->max, 60U);
    EXPECT_EQ(result->voterName, "voter1");
}

HWTEST_F(DeliverVoteAdditionalTest, ForceUseAppVsyncRequiresExactExtensionInfo, Function | SmallTest | Level0)
{
    auto voter = std::make_shared<HgmVoter>(voters);
    VoteInfo voteInfo;
    voteInfo.voterName = "voter1";
    voteInfo.pid = 123;
    voteInfo.extInfo = "OTHER_FORCE_USE_APP_VSYNC";
    ASSERT_TRUE(voter->DeliverVote(voteInfo, true));
    EXPECT_FALSE(voter->CheckForceUseAppVSync());

    voteInfo.extInfo = "FORCE_USE_APP_VSYNC";
    voteInfo.min = 31;
    ASSERT_TRUE(voter->DeliverVote(voteInfo, true));
    EXPECT_TRUE(voter->CheckForceUseAppVSync());
}

HWTEST_F(DeliverVoteAdditionalTest, RemovingUnknownPidLeavesOtherVotesIntact, Function | SmallTest | Level0)
{
    auto voter = std::make_shared<HgmVoter>(voters);
    VoteInfo existing;
    existing.voterName = "voter1";
    existing.min = 30;
    existing.max = 120;
    existing.pid = 123;
    VoteInfo missing = existing;
    missing.pid = 456;
    ASSERT_TRUE(voter->DeliverVote(existing, true));

    EXPECT_FALSE(voter->DeliverVote(missing, false));
    const auto result = voter->ProcessVote();
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result->pid, existing.pid);
}

HWTEST_F(
    DeliverVoteAdditionalTest, VoteInfoMergeUpdatesIdentityButPreservesRangeAndBundle, Function | SmallTest | Level0)
{
    VoteInfo current;
    current.voterName = "old-voter";
    current.min = 40;
    current.max = 120;
    current.pid = 10;
    current.extInfo = "old";
    current.bundleName = "old.bundle";
    VoteInfo incoming;
    incoming.voterName = "new-voter";
    incoming.min = 60;
    incoming.max = 90;
    incoming.pid = 20;
    incoming.extInfo = "new";
    incoming.bundleName = "new.bundle";

    current.Merge(incoming);

    EXPECT_EQ(current.voterName, "new-voter");
    EXPECT_EQ(current.pid, 20);
    EXPECT_EQ(current.extInfo, "new");
    EXPECT_EQ(current.min, 40U);
    EXPECT_EQ(current.max, 120U);
    EXPECT_EQ(current.bundleName, "old.bundle");
}

HWTEST_F(DeliverVoteAdditionalTest, VoteInfoSetRangeChangesOnlyBounds, Function | SmallTest | Level0)
{
    VoteInfo voteInfo;
    voteInfo.voterName = "voter1";
    voteInfo.pid = 123;
    voteInfo.extInfo = "reason";
    voteInfo.bundleName = "bundle";

    voteInfo.SetRange(60, 90);

    EXPECT_EQ(voteInfo.min, 60U);
    EXPECT_EQ(voteInfo.max, 90U);
    EXPECT_EQ(voteInfo.voterName, "voter1");
    EXPECT_EQ(voteInfo.pid, 123);
    EXPECT_EQ(voteInfo.extInfo, "reason");
    EXPECT_EQ(voteInfo.bundleName, "bundle");
}

HWTEST_F(DeliverVoteAdditionalTest, VoteInfoStringRepresentationsIncludeExpectedFields, Function | SmallTest | Level0)
{
    VoteInfo voteInfo;
    voteInfo.voterName = "game";
    voteInfo.min = 60;
    voteInfo.max = 120;
    voteInfo.pid = 42;
    voteInfo.extInfo = "touch";
    voteInfo.bundleName = "com.example.game";

    EXPECT_EQ(voteInfo.ToString(7),
        "VOTER_NAME:game;PREFERRED:120;EXT_INFO:touch;PID:42;BUNDLE_NAME:com.example.game;TIMESTAMP:7.");
    EXPECT_EQ(voteInfo.ToSimpleString(), "game 120 touch");
}

HWTEST_F(DeliverVoteAdditionalTest, VoteInfoEqualityIncludesEveryStoredField, Function | SmallTest | Level0)
{
    VoteInfo first;
    first.voterName = "game";
    first.min = 60;
    first.max = 120;
    first.pid = 42;
    first.extInfo = "touch";
    first.bundleName = "com.example.game";
    VoteInfo second = first;

    EXPECT_EQ(first, second);
    second.bundleName = "com.other.game";
    EXPECT_NE(first, second);
    second = first;
    second.min = 90;
    EXPECT_NE(first, second);
}

HWTEST_F(DeliverVoteAdditionalTest, MergeRangeBoundaryMatrixProducesExpectedClamps, Function | SmallTest | Level0)
{
    struct MergeCase {
        VoteRange initial;
        VoteRange incoming;
        VoteRange expected;
        bool finished;
        bool mergeInfo;
    };
    const std::array<MergeCase, 12> cases {
        { { { OLED_40_HZ, OLED_120_HZ }, { OLED_60_HZ, OLED_90_HZ }, { OLED_60_HZ, OLED_90_HZ }, false, true },
            { { OLED_40_HZ, OLED_120_HZ }, { OLED_30_HZ, OLED_144_HZ }, { OLED_40_HZ, OLED_120_HZ }, false, false },
            { { OLED_40_HZ, OLED_120_HZ }, { OLED_144_HZ, OLED_144_HZ }, { OLED_120_HZ, OLED_120_HZ }, true, false },
            { { OLED_40_HZ, OLED_120_HZ }, { OLED_30_HZ, OLED_30_HZ }, { OLED_40_HZ, OLED_40_HZ }, true, true },
            { { OLED_40_HZ, OLED_120_HZ }, { OLED_120_HZ, OLED_144_HZ }, { OLED_120_HZ, OLED_120_HZ }, true, false },
            { { OLED_40_HZ, OLED_120_HZ }, { OLED_40_HZ, OLED_40_HZ }, { OLED_40_HZ, OLED_40_HZ }, true, true },
            { { OLED_30_HZ, OLED_144_HZ }, { OLED_60_HZ, OLED_120_HZ }, { OLED_60_HZ, OLED_120_HZ }, false, true },
            { { OLED_60_HZ, OLED_90_HZ }, { OLED_30_HZ, OLED_120_HZ }, { OLED_60_HZ, OLED_90_HZ }, false, false },
            { { OLED_40_HZ, OLED_120_HZ }, { OLED_50_HZ, OLED_120_HZ }, { OLED_50_HZ, OLED_120_HZ }, false, false },
            { { OLED_40_HZ, OLED_120_HZ }, { OLED_30_HZ, OLED_110_HZ }, { OLED_40_HZ, OLED_110_HZ }, false, true },
            { { OLED_60_HZ, OLED_90_HZ }, { OLED_90_HZ, OLED_120_HZ }, { OLED_90_HZ, OLED_90_HZ }, true, false },
            { { OLED_90_HZ, OLED_120_HZ }, { OLED_30_HZ, OLED_90_HZ }, { OLED_90_HZ, OLED_90_HZ }, true, true } }
    };
    for (const auto& testCase : cases) {
        VoteRange actual = testCase.initial;
        const auto [finished, mergeInfo] = HgmVoter::MergeRangeByPriority(actual, testCase.incoming);
        EXPECT_EQ(actual.first, testCase.expected.first);
        EXPECT_EQ(actual.second, testCase.expected.second);
        EXPECT_EQ(finished, testCase.finished);
        EXPECT_EQ(mergeInfo, testCase.mergeInfo);
    }
}

HWTEST_F(DeliverVoteAdditionalTest, LatestPidVoteWinsWithinOneVoterBucket, Function | SmallTest | Level0)
{
    auto voter = std::make_shared<HgmVoter>(voters);
    VoteInfo earlier;
    earlier.voterName = "voter1";
    earlier.min = 30;
    earlier.max = 120;
    earlier.pid = 101;
    VoteInfo later = earlier;
    later.min = 60;
    later.max = 90;
    later.pid = 202;
    ASSERT_TRUE(voter->DeliverVote(earlier, true));
    ASSERT_TRUE(voter->DeliverVote(later, true));
    ASSERT_EQ(voter->voteRecord_["voter1"].first.size(), 2u);

    const auto result = voter->ProcessVote();

    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result->pid, later.pid);
    EXPECT_EQ(result->min, later.min);
    EXPECT_EQ(result->max, later.max);
    EXPECT_EQ(voter->voteRecord_["voter1"].second, true);
}

HWTEST_F(DeliverVoteAdditionalTest, FixedHighPriorityVoteMakesLowerPriorityIneffective, Function | SmallTest | Level0)
{
    auto voter = std::make_shared<HgmVoter>(voters);
    VoteInfo fixed;
    fixed.voterName = "voter1";
    fixed.min = 60;
    fixed.max = 60;
    fixed.pid = 1;
    VoteInfo lower = fixed;
    lower.voterName = "voter2";
    lower.min = 90;
    lower.max = 90;
    lower.pid = 2;
    ASSERT_TRUE(voter->DeliverVote(fixed, true));
    ASSERT_TRUE(voter->DeliverVote(lower, true));

    const auto result = voter->ProcessVote();

    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result->voterName, "voter1");
    EXPECT_EQ(result->min, 60U);
    EXPECT_EQ(result->max, 60U);
    EXPECT_TRUE(voter->voteRecord_["voter1"].second);
    EXPECT_FALSE(voter->voteRecord_["voter2"].second);
}

HWTEST_F(DeliverVoteAdditionalTest, ForceUseAppVsyncDisappearsAfterRemovingMarkedVote, Function | SmallTest | Level0)
{
    auto voter = std::make_shared<HgmVoter>(voters);
    VoteInfo marked;
    marked.voterName = "voter1";
    marked.pid = 71;
    marked.min = 60;
    marked.max = 120;
    marked.extInfo = "FORCE_USE_APP_VSYNC";
    ASSERT_TRUE(voter->DeliverVote(marked, true));
    ASSERT_TRUE(voter->CheckForceUseAppVSync());

    EXPECT_TRUE(voter->DeliverVote(marked, false));

    EXPECT_FALSE(voter->CheckForceUseAppVSync());
    EXPECT_TRUE(voter->voteRecord_["voter1"].first.empty());
    EXPECT_FALSE(voter->DeliverVote(marked, false));
}

HWTEST_F(DeliverVoteAdditionalTest, EmptyHigherPriorityBucketDoesNotBlockActiveVote, Function | SmallTest | Level0)
{
    auto voter = std::make_shared<HgmVoter>(voters);
    VoteInfo clear;
    clear.voterName = "voter1";
    clear.pid = 0;
    EXPECT_FALSE(voter->DeliverVote(clear, false));
    EXPECT_TRUE(voter->voteRecord_["voter1"].first.empty());
    VoteInfo active;
    active.voterName = "voter2";
    active.min = 60;
    active.max = 90;
    active.pid = 501;
    ASSERT_TRUE(voter->DeliverVote(active, true));

    const auto result = voter->ProcessVote();

    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result->voterName, "voter2");
    EXPECT_EQ(result->pid, active.pid);
    EXPECT_EQ(result->min, active.min);
    EXPECT_EQ(result->max, active.max);
    EXPECT_TRUE(voter->voteRecord_["voter1"].second);
    EXPECT_TRUE(voter->voteRecord_["voter2"].second);
}

HWTEST_F(DeliverVoteAdditionalTest, UpdatingAndRemovingOnePidPreservesOtherVoteRecords, Function | SmallTest | Level0)
{
    auto voter = std::make_shared<HgmVoter>(voters);
    VoteInfo first;
    first.voterName = "voter1";
    first.min = 40;
    first.max = 120;
    first.pid = 601;
    VoteInfo second = first;
    second.min = 30;
    second.max = 90;
    second.pid = 602;
    ASSERT_TRUE(voter->DeliverVote(first, true));
    ASSERT_TRUE(voter->DeliverVote(second, true));

    first.min = 60;
    first.max = 100;
    EXPECT_TRUE(voter->DeliverVote(first, true));
    const auto& afterUpdate = voter->voteRecord_["voter1"].first;
    ASSERT_EQ(afterUpdate.size(), 2u);
    EXPECT_EQ(afterUpdate[0].pid, second.pid);
    EXPECT_EQ(afterUpdate[0].min, second.min);
    EXPECT_EQ(afterUpdate[0].max, second.max);
    EXPECT_EQ(afterUpdate[1].pid, first.pid);
    EXPECT_EQ(afterUpdate[1].min, 60U);
    EXPECT_EQ(afterUpdate[1].max, 100U);

    EXPECT_TRUE(voter->DeliverVote(second, false));
    const auto& afterRemoval = voter->voteRecord_["voter1"].first;
    ASSERT_EQ(afterRemoval.size(), 1u);
    EXPECT_EQ(afterRemoval.front().pid, first.pid);
    EXPECT_EQ(afterRemoval.front().min, 60U);
    EXPECT_EQ(afterRemoval.front().max, 100U);
}

HWTEST_F(DeliverVoteAdditionalTest, RemovingPidOnlyAffectsNamedVoterBucket, Function | SmallTest | Level0)
{
    auto voter = std::make_shared<HgmVoter>(voters);
    VoteInfo first;
    first.voterName = "voter1";
    first.min = 40;
    first.max = 120;
    first.pid = 701;
    VoteInfo second = first;
    second.voterName = "voter2";
    second.min = 60;
    second.max = 90;
    ASSERT_TRUE(voter->DeliverVote(first, true));
    ASSERT_TRUE(voter->DeliverVote(second, true));

    EXPECT_TRUE(voter->DeliverVote(first, false));

    EXPECT_TRUE(voter->voteRecord_["voter1"].first.empty());
    const auto& remaining = voter->voteRecord_["voter2"].first;
    ASSERT_EQ(remaining.size(), 1u);
    EXPECT_EQ(remaining.front().pid, second.pid);
    EXPECT_EQ(remaining.front().min, second.min);
    EXPECT_EQ(remaining.front().max, second.max);
    const auto result = voter->ProcessVote();
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result->voterName, second.voterName);
    EXPECT_EQ(result->pid, second.pid);
    EXPECT_EQ(result->min, second.min);
    EXPECT_EQ(result->max, second.max);
}

} // namespace Rosen
} // namespace OHOS

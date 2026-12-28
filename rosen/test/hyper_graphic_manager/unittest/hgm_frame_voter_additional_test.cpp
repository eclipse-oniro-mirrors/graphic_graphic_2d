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

#include <gtest/gtest.h>
#include <limits>
#include <test_header.h>
#include <vector>

#include "hgm_frame_rate_manager.h"
#include "hgm_test_base.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace Rosen {
class HgmFrameVoterAdditionalTest : public HgmTestBase {
public:
    static void SetUpTestCase()
    {
        HgmTestBase::SetUpTestCase();
    }
    static void TearDownTestCase() {}
    void SetUp() override {}
    void TearDown() override {}
};

HWTEST_F(HgmFrameVoterAdditionalTest, HigherMinimumBeyondMaximumClampsToMaximum, Function | SmallTest | Level0)
{
    VoteRange current { OLED_40_HZ, OLED_120_HZ };

    const auto [finished, mergeInfo] = HgmVoter::MergeRangeByPriority(current, { OLED_144_HZ, OLED_144_HZ });

    EXPECT_TRUE(finished);
    EXPECT_FALSE(mergeInfo);
    EXPECT_EQ(current.first, OLED_120_HZ);
    EXPECT_EQ(current.second, OLED_120_HZ);
}

HWTEST_F(HgmFrameVoterAdditionalTest, LowerMaximumBelowMinimumClampsToMinimum, Function | SmallTest | Level0)
{
    VoteRange current { OLED_40_HZ, OLED_120_HZ };

    const auto [finished, mergeInfo] = HgmVoter::MergeRangeByPriority(current, { OLED_30_HZ, OLED_30_HZ });

    EXPECT_TRUE(finished);
    EXPECT_TRUE(mergeInfo);
    EXPECT_EQ(current.first, OLED_40_HZ);
    EXPECT_EQ(current.second, OLED_40_HZ);
}

HWTEST_F(HgmFrameVoterAdditionalTest, NonRestrictiveRangeLeavesCurrentVoteUnchanged, Function | SmallTest | Level0)
{
    VoteRange current { OLED_40_HZ, OLED_120_HZ };

    const auto [finished, mergeInfo] = HgmVoter::MergeRangeByPriority(current, { OLED_30_HZ, OLED_144_HZ });

    EXPECT_FALSE(finished);
    EXPECT_FALSE(mergeInfo);
    EXPECT_EQ(current.first, OLED_40_HZ);
    EXPECT_EQ(current.second, OLED_120_HZ);
}

HWTEST_F(HgmFrameVoterAdditionalTest, MatchingFixedRangeCompletesVoteSelection, Function | SmallTest | Level0)
{
    VoteRange current { OLED_60_HZ, OLED_120_HZ };

    const auto [finished, mergeInfo] = HgmVoter::MergeRangeByPriority(current, { OLED_90_HZ, OLED_90_HZ });

    EXPECT_TRUE(finished);
    EXPECT_TRUE(mergeInfo);
    EXPECT_EQ(current.first, OLED_90_HZ);
    EXPECT_EQ(current.second, OLED_90_HZ);
}

HWTEST_F(HgmFrameVoterAdditionalTest, InvalidVoteRangeIsRejectedWithoutChangingRecord, Function | SmallTest | Level0)
{
    HgmFrameRateManager mgr;
    auto& voter = mgr.frameVoter_;
    const size_t initialSize = voter.voteRecord_["VOTER_GAMES"].first.size();

    voter.DeliverVote({ "VOTER_GAMES", OLED_120_HZ, OLED_60_HZ, DEFAULT_PID }, true);

    EXPECT_EQ(voter.voteRecord_["VOTER_GAMES"].first.size(), initialSize);
    EXPECT_EQ(voter.pidRecord_.count(DEFAULT_PID), 0u);
}

HWTEST_F(HgmFrameVoterAdditionalTest, RemoveVoteDeletesOnlyTheMatchingPid, Function | SmallTest | Level0)
{
    HgmFrameRateManager mgr;
    auto& voter = mgr.frameVoter_;
    voter.DeliverVote({ "VOTER_GAMES", OLED_60_HZ, OLED_90_HZ, 101 }, true);
    voter.DeliverVote({ "VOTER_GAMES", OLED_90_HZ, OLED_120_HZ, 102 }, true);

    voter.DeliverVote({ "VOTER_GAMES", OLED_60_HZ, OLED_90_HZ, 101 }, false);

    const auto& votes = voter.voteRecord_["VOTER_GAMES"].first;
    ASSERT_EQ(votes.size(), 1u);
    EXPECT_EQ(votes.front().pid, 102);
    EXPECT_EQ(votes.front().min, OLED_90_HZ);
}

HWTEST_F(HgmFrameVoterAdditionalTest, RemoveVoteWithZeroPidClearsVoterBucket, Function | SmallTest | Level0)
{
    HgmFrameRateManager mgr;
    auto& voter = mgr.frameVoter_;
    voter.DeliverVote({ "VOTER_GAMES", OLED_60_HZ, OLED_90_HZ, 101 }, true);
    voter.DeliverVote({ "VOTER_GAMES", OLED_90_HZ, OLED_120_HZ, 102 }, true);
    ASSERT_EQ(voter.voteRecord_["VOTER_GAMES"].first.size(), 2u);

    voter.DeliverVote({ "VOTER_GAMES", OLED_MIN_HZ, OLED_MAX_HZ, 0 }, false);

    EXPECT_TRUE(voter.voteRecord_["VOTER_GAMES"].first.empty());
}

HWTEST_F(HgmFrameVoterAdditionalTest, CleanUnknownPidLeavesVotesUnchanged, Function | SmallTest | Level0)
{
    HgmFrameRateManager mgr;
    auto& voter = mgr.frameVoter_;
    voter.DeliverVote({ "VOTER_GAMES", OLED_60_HZ, OLED_90_HZ, 101 }, true);
    voter.DeliverVote({ "VOTER_LTPO", OLED_90_HZ, OLED_120_HZ, 102 }, true);

    voter.CleanVote(999);

    EXPECT_EQ(voter.voteRecord_["VOTER_GAMES"].first.size(), 1u);
    EXPECT_EQ(voter.voteRecord_["VOTER_LTPO"].first.size(), 1u);
}

HWTEST_F(HgmFrameVoterAdditionalTest, SkipVirtualDisplayChangeTracksTransitions, Function | SmallTest | Level0)
{
    HgmFrameRateManager mgr;
    auto& voter = mgr.frameVoter_;
    EXPECT_FALSE(voter.IsSkipVirtualDisplayChanged());

    voter.SetSkipVirtualDisplay(true);
    EXPECT_TRUE(voter.IsSkipVirtualDisplayChanged());

    voter.SetSkipVirtualDisplay(true);
    EXPECT_FALSE(voter.IsSkipVirtualDisplayChanged());

    voter.SetSkipVirtualDisplay(false);
    EXPECT_TRUE(voter.IsSkipVirtualDisplayChanged());
}

HWTEST_F(HgmFrameVoterAdditionalTest, UpdateVoteRuleCallbackReceivesDefaultOrder, Function | SmallTest | Level0)
{
    HgmFrameRateManager mgr;
    auto& voter = mgr.frameVoter_;
    bool callbackInvoked = false;
    voter.SetUpdateVoteRuleCallback([&callbackInvoked](std::vector<std::string>& voters) {
        callbackInvoked = true;
        ASSERT_FALSE(voters.empty());
        EXPECT_EQ(voters.front(), "VOTER_THERMAL");
        voters = { "VOTER_GAMES" };
    });
    voter.DeliverVote({ "VOTER_GAMES", OLED_90_HZ, OLED_90_HZ, DEFAULT_PID }, true);

    const auto result = voter.ProcessVote("test", 1, 1);

    EXPECT_TRUE(callbackInvoked);
    EXPECT_EQ(result.second.first, OLED_90_HZ);
    EXPECT_EQ(result.second.second, OLED_90_HZ);
}

HWTEST_F(HgmFrameVoterAdditionalTest, CheckVoteCallbackCanRejectCandidate, Function | SmallTest | Level0)
{
    HgmFrameRateManager mgr;
    auto& voter = mgr.frameVoter_;
    voter.DeliverVote({ "VOTER_GAMES", OLED_90_HZ, OLED_90_HZ, DEFAULT_PID }, true);
    voter.SetCheckVoteCallback([](const std::string&, VoteInfo&) { return false; });

    const auto result = voter.ProcessVote("test", 1, 1);

    EXPECT_EQ(result.second.first, OLED_MIN_HZ);
    EXPECT_EQ(result.second.second, OLED_MAX_HZ);
    voter.SetCheckVoteCallback(nullptr);
}

HWTEST_F(HgmFrameVoterAdditionalTest, TouchVoteIsIgnoredWhenHighFrameTouchIsDisabled, Function | SmallTest | Level0)
{
    HgmFrameRateManager mgr;
    auto& voter = mgr.frameVoter_;
    voter.SetDisableTouchHighFrame(true);
    voter.DeliverVote({ "VOTER_TOUCH", OLED_120_HZ, OLED_120_HZ, DEFAULT_PID }, true);

    const auto result = voter.ProcessVote("test", 1, 1);

    EXPECT_EQ(result.second.first, OLED_MIN_HZ);
    EXPECT_EQ(result.second.second, OLED_MAX_HZ);
}

HWTEST_F(HgmFrameVoterAdditionalTest, CleanVoteRemovesPidFromEveryVoterBucket, Function | SmallTest | Level0)
{
    HgmFrameRateManager mgr;
    auto& voter = mgr.frameVoter_;
    voter.DeliverVote({ "VOTER_GAMES", OLED_60_HZ, OLED_90_HZ, 201 }, true);
    voter.DeliverVote({ "VOTER_LTPO", OLED_90_HZ, OLED_120_HZ, 201 }, true);

    voter.CleanVote(201);

    EXPECT_TRUE(voter.voteRecord_["VOTER_GAMES"].first.empty());
    EXPECT_TRUE(voter.voteRecord_["VOTER_LTPO"].first.empty());
    EXPECT_EQ(voter.pidRecord_.count(201), 0u);
}

HWTEST_F(HgmFrameVoterAdditionalTest, RemovingUnknownPidDoesNotNotifyChangeCallback, Function | SmallTest | Level0)
{
    HgmFrameRateManager mgr;
    auto& voter = mgr.frameVoter_;
    int callbackCount = 0;
    voter.SetChangeRangeCallback([&callbackCount](const std::string&) { ++callbackCount; });

    voter.DeliverVote({ "VOTER_GAMES", OLED_60_HZ, OLED_90_HZ, 301 }, false);

    EXPECT_TRUE(voter.voteRecord_["VOTER_GAMES"].first.empty());
    EXPECT_EQ(callbackCount, 0);
}

HWTEST_F(HgmFrameVoterAdditionalTest, RepeatedPackageVoteNotifiesSafetyRecheck, Function | SmallTest | Level0)
{
    HgmFrameRateManager mgr;
    auto& voter = mgr.frameVoter_;
    int callbackCount = 0;
    std::string lastChangedVoter;
    voter.SetChangeRangeCallback([&](const std::string& changedVoter) {
        ++callbackCount;
        lastChangedVoter = changedVoter;
    });
    const VoteInfo vote { "VOTER_PACKAGES", OLED_60_HZ, OLED_120_HZ, 302 };

    voter.DeliverVote(vote, true);
    voter.DeliverVote(vote, true);

    EXPECT_EQ(callbackCount, 2);
    EXPECT_TRUE(lastChangedVoter.empty());
    EXPECT_EQ(voter.voteRecord_["VOTER_PACKAGES"].first.size(), 1u);
}

HWTEST_F(
    HgmFrameVoterAdditionalTest, RepeatedGameVoteReprocessesAfterVirtualDisplayToggle, Function | SmallTest | Level0)
{
    HgmFrameRateManager mgr;
    auto& voter = mgr.frameVoter_;
    int callbackCount = 0;
    std::string lastChangedVoter;
    voter.SetChangeRangeCallback([&](const std::string& changedVoter) {
        ++callbackCount;
        lastChangedVoter = changedVoter;
    });
    const VoteInfo vote { "VOTER_GAMES", OLED_90_HZ, OLED_120_HZ, 303 };
    voter.DeliverVote(vote, true);

    voter.SetSkipVirtualDisplay(true);
    voter.DeliverVote(vote, true);

    EXPECT_EQ(callbackCount, 2);
    EXPECT_EQ(lastChangedVoter, "VOTER_GAMES");
    EXPECT_EQ(voter.voteRecord_["VOTER_GAMES"].first.size(), 1u);
}

HWTEST_F(HgmFrameVoterAdditionalTest, ConfiguredPriorityOrderSelectsTheFirstFixedVote, Function | SmallTest | Level0)
{
    HgmFrameRateManager mgr;
    auto& voter = mgr.frameVoter_;
    voter.DeliverVote({ "VOTER_GAMES", OLED_90_HZ, OLED_90_HZ, 401 }, true);
    voter.DeliverVote({ "VOTER_PACKAGES", OLED_60_HZ, OLED_60_HZ, 402 }, true);
    voter.SetUpdateVoteRuleCallback(
        [](std::vector<std::string>& voters) { voters = { "VOTER_PACKAGES", "VOTER_GAMES" }; });

    const auto packageFirst = voter.ProcessVote("custom-order", 1, 1);

    EXPECT_EQ(packageFirst.first.voterName, "VOTER_PACKAGES");
    EXPECT_EQ(packageFirst.first.pid, 402);
    EXPECT_EQ(packageFirst.second.first, OLED_60_HZ);
    EXPECT_EQ(packageFirst.second.second, OLED_60_HZ);

    voter.SetUpdateVoteRuleCallback(
        [](std::vector<std::string>& voters) { voters = { "VOTER_GAMES", "VOTER_PACKAGES" }; });
    const auto gameFirst = voter.ProcessVote("custom-order", 1, 1);

    EXPECT_EQ(gameFirst.first.voterName, "VOTER_GAMES");
    EXPECT_EQ(gameFirst.first.pid, 401);
    EXPECT_EQ(gameFirst.second.first, OLED_90_HZ);
    EXPECT_EQ(gameFirst.second.second, OLED_90_HZ);
}

HWTEST_F(
    HgmFrameVoterAdditionalTest, RejectedHigherPriorityVoteFallsThroughToNextCandidate, Function | SmallTest | Level0)
{
    HgmFrameRateManager mgr;
    auto& voter = mgr.frameVoter_;
    voter.DeliverVote({ "VOTER_GAMES", OLED_120_HZ, OLED_120_HZ, 411 }, true);
    voter.DeliverVote({ "VOTER_PACKAGES", OLED_60_HZ, OLED_90_HZ, 412 }, true);
    voter.SetUpdateVoteRuleCallback(
        [](std::vector<std::string>& voters) { voters = { "VOTER_GAMES", "VOTER_PACKAGES" }; });
    voter.SetCheckVoteCallback([](const std::string& name, VoteInfo&) { return name != "VOTER_GAMES"; });

    const auto result = voter.ProcessVote("filtered-order", 1, 1);

    EXPECT_EQ(result.first.voterName, "VOTER_PACKAGES");
    EXPECT_EQ(result.first.pid, 412);
    EXPECT_EQ(result.second.first, OLED_60_HZ);
    EXPECT_EQ(result.second.second, OLED_90_HZ);
    voter.SetCheckVoteCallback(nullptr);
}

HWTEST_F(HgmFrameVoterAdditionalTest, CleanVoteRemovesMatchingPidAcrossBucketsAndPreservesOthers,
    Function | SmallTest | Level0)
{
    HgmFrameRateManager mgr;
    auto& voter = mgr.frameVoter_;
    voter.DeliverVote({ "VOTER_GAMES", OLED_60_HZ, OLED_90_HZ, 421 }, true);
    voter.DeliverVote({ "VOTER_GAMES", OLED_90_HZ, OLED_120_HZ, 422 }, true);
    voter.DeliverVote({ "VOTER_LTPO", OLED_30_HZ, OLED_60_HZ, 421 }, true);
    voter.DeliverVote({ "VOTER_SCENE", OLED_60_HZ, OLED_120_HZ, 421 }, true);
    ASSERT_EQ(voter.voteRecord_["VOTER_GAMES"].first.size(), 2u);
    ASSERT_EQ(voter.voteRecord_["VOTER_LTPO"].first.size(), 1u);
    ASSERT_EQ(voter.voteRecord_["VOTER_SCENE"].first.size(), 1u);

    voter.CleanVote(421);

    const auto& gameVotes = voter.voteRecord_["VOTER_GAMES"].first;
    const auto& ltpoVotes = voter.voteRecord_["VOTER_LTPO"].first;
    const auto& sceneVotes = voter.voteRecord_["VOTER_SCENE"].first;
    ASSERT_EQ(gameVotes.size(), 1u);
    EXPECT_EQ(gameVotes.front().pid, 422);
    EXPECT_EQ(gameVotes.front().min, OLED_90_HZ);
    EXPECT_TRUE(ltpoVotes.empty());
    EXPECT_TRUE(sceneVotes.empty());
    EXPECT_EQ(voter.pidRecord_.count(421), 0u);
    EXPECT_EQ(voter.pidRecord_.count(422), 1u);
}

HWTEST_F(HgmFrameVoterAdditionalTest, RemovalAndClearOperationsAreIdempotent, Function | SmallTest | Level0)
{
    HgmFrameRateManager mgr;
    auto& voter = mgr.frameVoter_;
    int callbackCount = 0;
    voter.SetChangeRangeCallback([&callbackCount](const std::string&) { ++callbackCount; });
    voter.DeliverVote({ "VOTER_GAMES", OLED_60_HZ, OLED_90_HZ, 431 }, true);
    ASSERT_EQ(callbackCount, 1);

    voter.DeliverVote({ "VOTER_GAMES", OLED_60_HZ, OLED_90_HZ, 999 }, false);
    EXPECT_EQ(callbackCount, 1);
    ASSERT_EQ(voter.voteRecord_["VOTER_GAMES"].first.size(), 1u);

    voter.DeliverVote({ "VOTER_GAMES", OLED_MIN_HZ, OLED_MAX_HZ, 0 }, false);
    EXPECT_EQ(callbackCount, 2);
    EXPECT_TRUE(voter.voteRecord_["VOTER_GAMES"].first.empty());

    voter.DeliverVote({ "VOTER_GAMES", OLED_MIN_HZ, OLED_MAX_HZ, 0 }, false);
    EXPECT_EQ(callbackCount, 2);
    EXPECT_TRUE(voter.voteRecord_["VOTER_GAMES"].first.empty());
}

HWTEST_F(HgmFrameVoterAdditionalTest, CheckVoteCallbackCanNarrowCandidateRange, Function | SmallTest | Level0)
{
    HgmFrameRateManager mgr;
    auto& voter = mgr.frameVoter_;
    voter.DeliverVote({ "VOTER_GAMES", OLED_60_HZ, OLED_120_HZ, 441 }, true);
    voter.SetUpdateVoteRuleCallback([](std::vector<std::string>& voters) { voters = { "VOTER_GAMES" }; });
    int checkedCandidates = 0;
    voter.SetCheckVoteCallback([&checkedCandidates](const std::string& name, VoteInfo& voteInfo) {
        ++checkedCandidates;
        EXPECT_EQ(name, "VOTER_GAMES");
        voteInfo.min = OLED_90_HZ;
        voteInfo.max = OLED_90_HZ;
        return true;
    });

    const auto result = voter.ProcessVote("narrowed-range", 1, 1);

    EXPECT_EQ(checkedCandidates, 1);
    EXPECT_EQ(result.first.voterName, "VOTER_GAMES");
    EXPECT_EQ(result.first.min, OLED_90_HZ);
    EXPECT_EQ(result.first.max, OLED_90_HZ);
    EXPECT_EQ(result.second.first, OLED_90_HZ);
    EXPECT_EQ(result.second.second, OLED_90_HZ);
    voter.SetCheckVoteCallback(nullptr);
}

} // namespace Rosen
} // namespace OHOS

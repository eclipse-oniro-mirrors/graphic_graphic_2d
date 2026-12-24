/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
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

#include "gtest/gtest.h"

#include <vector>

#include "common/rs_recursion_depth_guard.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS::Rosen {
namespace {
constexpr int32_t TEST_MAX_DEPTH = 3;
constexpr int32_t DEEP_MAX_DEPTH = 20000;
constexpr int32_t CHAIN_LENGTH = 20;
constexpr int32_t TRUNCATE_MAX_DEPTH = 5;

struct DepthProbeNode {
    std::vector<DepthProbeNode*> children;
    bool onTree = false;
    int32_t visited = 0;

    void Walk(bool flag, int32_t maxDepth)
    {
        if (flag == onTree) {
            return;
        }
        RSRecursionDepthGuard guard(maxDepth);
        onTree = flag;
        visited++;
        if (guard.ExceedsLimit()) {
            return;
        }
        for (auto* child : children) {
            child->Walk(flag, maxDepth);
        }
    }
};
} // namespace

class RSRecursionDepthGuardTest : public testing::Test {
public:
    static void SetUpTestCase() {}
    static void TearDownTestCase() {}
    void SetUp() override {}
    void TearDown() override {}
};

/**
 * @tc.name: RSRecursionDepthGuard_001
 * @tc.desc: sequential guards do not accumulate depth
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRecursionDepthGuardTest, RSRecursionDepthGuard_001, TestSize.Level1)
{
    {
        RSRecursionDepthGuard firstGuard(TEST_MAX_DEPTH);
        EXPECT_EQ(firstGuard.GetDepth(), 1);
    }
    {
        RSRecursionDepthGuard secondGuard(TEST_MAX_DEPTH);
        EXPECT_EQ(secondGuard.GetDepth(), 1);
    }
    RSRecursionDepthGuard probe(TEST_MAX_DEPTH);
    EXPECT_EQ(probe.GetDepth(), 1);
    EXPECT_EQ(probe.GetMaxDepth(), TEST_MAX_DEPTH);
}

/**
 * @tc.name: RSRecursionDepthGuard_002
 * @tc.desc: nested guards report the shared nesting depth
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRecursionDepthGuardTest, RSRecursionDepthGuard_002, TestSize.Level1)
{
    RSRecursionDepthGuard level1(TEST_MAX_DEPTH);
    EXPECT_EQ(level1.GetDepth(), 1);
    RSRecursionDepthGuard level2(TEST_MAX_DEPTH);
    EXPECT_EQ(level2.GetDepth(), 2);
    RSRecursionDepthGuard level3(TEST_MAX_DEPTH);
    EXPECT_EQ(level3.GetDepth(), 3);
}

/**
 * @tc.name: RSRecursionDepthGuard_003
 * @tc.desc: ExceedsLimit becomes true exactly at maxDepth
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRecursionDepthGuardTest, RSRecursionDepthGuard_003, TestSize.Level1)
{
    RSRecursionDepthGuard level1(TEST_MAX_DEPTH);
    EXPECT_FALSE(level1.ExceedsLimit());
    RSRecursionDepthGuard level2(TEST_MAX_DEPTH);
    EXPECT_FALSE(level2.ExceedsLimit());
    RSRecursionDepthGuard level3(TEST_MAX_DEPTH);
    EXPECT_TRUE(level3.ExceedsLimit());
}

/**
 * @tc.name: RSRecursionDepthGuard_004
 * @tc.desc: depth is rolled back when an inner guard goes out of scope
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRecursionDepthGuardTest, RSRecursionDepthGuard_004, TestSize.Level1)
{
    {
        RSRecursionDepthGuard outerGuard(TEST_MAX_DEPTH);
        {
            RSRecursionDepthGuard innerGuard(TEST_MAX_DEPTH);
            EXPECT_EQ(innerGuard.GetDepth(), 2);
        }
        EXPECT_EQ(outerGuard.GetDepth(), 1);
    }
    RSRecursionDepthGuard probe(TEST_MAX_DEPTH);
    EXPECT_EQ(probe.GetDepth(), 1);
}

/**
 * @tc.name: RSRecursionDepthGuard_005
 * @tc.desc: guards share one counter per thread, so a small limit is exceeded inside a deep outer guard
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRecursionDepthGuardTest, RSRecursionDepthGuard_005, TestSize.Level1)
{
    RSRecursionDepthGuard outerGuard(DEEP_MAX_DEPTH);
    EXPECT_FALSE(outerGuard.ExceedsLimit());
    RSRecursionDepthGuard innerGuard(1);
    EXPECT_EQ(innerGuard.GetDepth(), 2);
    EXPECT_TRUE(innerGuard.ExceedsLimit());
    EXPECT_FALSE(outerGuard.ExceedsLimit());
}

/**
 * @tc.name: RSRecursionDepthGuard_006
 * @tc.desc: a guarded recursion visits exactly maxDepth levels and leaves deeper nodes untouched
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRecursionDepthGuardTest, RSRecursionDepthGuard_006, TestSize.Level1)
{
    std::vector<DepthProbeNode> nodes(CHAIN_LENGTH);
    for (int32_t i = 0; i + 1 < CHAIN_LENGTH; i++) {
        nodes[i].children.push_back(&nodes[i + 1]);
    }

    nodes[0].Walk(true, TRUNCATE_MAX_DEPTH);

    int32_t visited = 0;
    for (const auto& node : nodes) {
        visited += node.visited;
    }
    EXPECT_EQ(visited, TRUNCATE_MAX_DEPTH);
    EXPECT_TRUE(nodes[TRUNCATE_MAX_DEPTH - 1].onTree);
    EXPECT_FALSE(nodes[TRUNCATE_MAX_DEPTH].onTree);
    EXPECT_FALSE(nodes[CHAIN_LENGTH - 1].onTree);
}

/**
 * @tc.name: RSRecursionDepthGuard_007
 * @tc.desc: a non-positive limit fails safe by reporting the limit at the first frame
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRecursionDepthGuardTest, RSRecursionDepthGuard_007, TestSize.Level2)
{
    {
        RSRecursionDepthGuard zeroGuard(0);
        EXPECT_EQ(zeroGuard.GetDepth(), 1);
        EXPECT_TRUE(zeroGuard.ExceedsLimit());
    }
    {
        RSRecursionDepthGuard negativeGuard(-1);
        EXPECT_EQ(negativeGuard.GetDepth(), 1);
        EXPECT_TRUE(negativeGuard.ExceedsLimit());
    }
}
} // namespace OHOS::Rosen

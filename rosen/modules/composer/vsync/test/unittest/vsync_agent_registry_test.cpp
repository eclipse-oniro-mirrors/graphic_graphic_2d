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

#include <gtest/gtest.h>
#include "vsync_agent_registry.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace Rosen {

class VsyncAgentRegistryTest : public testing::Test {
public:
    static void SetUpTestCase()
    {
        VsyncAgentRegistry::GetInstance().SetMultiScreenVsyncEnabled(false);
        VsyncAgentRegistry::GetInstance().SetAgent(nullptr);
    }

    static void TearDownTestCase()
    {
        VsyncAgentRegistry::GetInstance().SetMultiScreenVsyncEnabled(false);
        VsyncAgentRegistry::GetInstance().SetAgent(nullptr);
    }
};

namespace {
/*
 * Function: GetInstance_ReturnsSame
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test GetInstance returns the same singleton
 */
HWTEST_F(VsyncAgentRegistryTest, GetInstance_ReturnsSame, Function | MediumTest | Level3)
{
    auto& registry1 = VsyncAgentRegistry::GetInstance();
    auto& registry2 = VsyncAgentRegistry::GetInstance();
    ASSERT_EQ(&registry1, &registry2);
}

/*
 * Function: SetMultiScreenVsyncEnabled_AndIs
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test SetMultiScreenVsyncEnabled and IsMultiScreenVsyncEnabled
 */
HWTEST_F(VsyncAgentRegistryTest, SetMultiScreenVsyncEnabled_AndIs, Function | MediumTest | Level3)
{
    auto& registry = VsyncAgentRegistry::GetInstance();
    registry.SetMultiScreenVsyncEnabled(true);
    ASSERT_TRUE(registry.IsMultiScreenVsyncEnabled());
    registry.SetMultiScreenVsyncEnabled(false);
    ASSERT_FALSE(registry.IsMultiScreenVsyncEnabled());
}

/*
 * Function: SetAgent_NullThenGetAgent
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test SetAgent with nullptr and GetAgent returns nullptr
 */
HWTEST_F(VsyncAgentRegistryTest, SetAgent_NullThenGetAgent, Function | MediumTest | Level3)
{
    auto& registry = VsyncAgentRegistry::GetInstance();
    registry.SetAgent(nullptr);
    ASSERT_EQ(registry.GetAgent(), nullptr);
}
} // namespace
} // namespace Rosen
} // namespace OHOS

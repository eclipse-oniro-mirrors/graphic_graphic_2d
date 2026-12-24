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
#include "gmock/gmock.h"
#include <limits>
#include <parameter.h>
#include <parameters.h>
#include "param/sys_param.h"
#include "screen_manager/product_feature/fold/rs_fold_screen_manager.h"
#include "screen_manager/rs_screen_preprocessor.h"
#include "screen_manager/rs_screen_manager.h"
#include "platform/common/rs_system_properties.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS::Rosen {

class RSFoldScreenManagerTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;

private:
    static inline RSFoldScreenManager* foldScreenManager_;
    static inline RSScreenPreprocessor* rsScreenPreprocessor_;
    static inline RSScreenManager* rsScreenManager_;
    static inline RSScreenCallbackManager* callbackMgr_;
};

void RSFoldScreenManagerTest::SetUpTestCase()
{
    rsScreenManager_ = new RSScreenManager();
    rsScreenPreprocessor_ = new RSScreenPreprocessor(*rsScreenManager_, *rsScreenManager_->callbackMgr_, nullptr,
                                                     rsScreenManager_->isFoldScreenFlag_);
    foldScreenManager_ = new RSFoldScreenManager(*rsScreenPreprocessor_, nullptr);
}

void RSFoldScreenManagerTest::TearDownTestCase()
{
    delete foldScreenManager_;
    delete rsScreenPreprocessor_;
    delete rsScreenManager_;
}
void RSFoldScreenManagerTest::SetUp() {}
void RSFoldScreenManagerTest::TearDown() {}

/*
 * @tc.name: HandleSensorDataTest
 * @tc.desc: Test HandleSensorData
 * @tc.type: FUNC
 */
HWTEST_F(RSFoldScreenManagerTest, HandleSensorDataTest, TestSize.Level1)
{
    ASSERT_NE(nullptr, foldScreenManager_);
    foldScreenManager_->externalScreenId_ = 1;
    foldScreenManager_->HandleSensorData(0.f, 0.f);
    EXPECT_EQ(foldScreenManager_->activeScreenId_, foldScreenManager_->externalScreenId_);
    foldScreenManager_->HandleSensorData(0.f, 0.f);
    EXPECT_EQ(foldScreenManager_->activeScreenId_, foldScreenManager_->externalScreenId_);
    foldScreenManager_->HandleSensorData(0.f, 0.f);
    EXPECT_EQ(foldScreenManager_->activeScreenId_, foldScreenManager_->externalScreenId_);
    foldScreenManager_->HandleSensorData(180.f, 0.f);
    EXPECT_EQ(foldScreenManager_->activeScreenId_, foldScreenManager_->innerScreenId_);
    foldScreenManager_->HandleSensorData(180.f, 0.f);
    EXPECT_EQ(foldScreenManager_->activeScreenId_, foldScreenManager_->innerScreenId_);
    foldScreenManager_->HandleSensorData(180.f, 0.f);
    EXPECT_EQ(foldScreenManager_->activeScreenId_, foldScreenManager_->innerScreenId_);
    foldScreenManager_->HandleSensorData(0.f, 0.f);
    EXPECT_EQ(foldScreenManager_->activeScreenId_, foldScreenManager_->externalScreenId_);
    foldScreenManager_->activeScreenId_ = 0;
    foldScreenManager_->HandleSensorData(-1.f, 0.f);
    foldScreenManager_->HandleSensorData(0.f, -1.f);
    foldScreenManager_->HandleSensorData(200.f, 0.f);
    foldScreenManager_->HandleSensorData(0.f, 200.f);
}

/*
 * @tc.name: HandleSensorDataNonFiniteTest
 * @tc.desc: Test NaN and infinity do not change the active screen
 * @tc.type: FUNC
 */
HWTEST_F(RSFoldScreenManagerTest, HandleSensorDataNonFiniteTest, TestSize.Level1)
{
    ASSERT_NE(nullptr, foldScreenManager_);
    const float nonFiniteValues[] = {
        std::numeric_limits<float>::quiet_NaN(),
        std::numeric_limits<float>::infinity(),
        -std::numeric_limits<float>::infinity(),
    };
    foldScreenManager_->externalScreenId_ = 1;
    for (float value : nonFiniteValues) {
        foldScreenManager_->activeScreenId_ = INVALID_SCREEN_ID;
        foldScreenManager_->HandleSensorData(value, 0.f);
        EXPECT_EQ(foldScreenManager_->activeScreenId_, INVALID_SCREEN_ID);
        foldScreenManager_->activeScreenId_ = INVALID_SCREEN_ID;
        foldScreenManager_->HandleSensorData(0.f, value);
        EXPECT_EQ(foldScreenManager_->activeScreenId_, INVALID_SCREEN_ID);
    }
    foldScreenManager_->activeScreenId_ = foldScreenManager_->innerScreenId_;
}

/*
 * @tc.name: GetActiveScreenId_001
 * @tc.desc: Test GetActiveScreenId
 * @tc.type: FUNC
 * @tc.require: issueI8ECTE
 */
HWTEST_F(RSFoldScreenManagerTest, GetActiveScreenId_001, TestSize.Level1)
{
    ASSERT_NE(nullptr, foldScreenManager_);
    auto activeScreenId = foldScreenManager_->GetActiveScreenId();
    ASSERT_NE(INVALID_SCREEN_ID, activeScreenId);
}
/*
 * @tc.name: RegisterSensorCallbackTest001
 * @tc.desc: Test RegisterSensorCallback
 * @tc.type: FUNC
 * @tc.require: issueIBBM19
 */
HWTEST_F(RSFoldScreenManagerTest, RegisterSensorCallbackTest001, TestSize.Level1)
{
    ASSERT_NE(foldScreenManager_, nullptr);
    // when hasRegisterSensorCallback_ is true
    foldScreenManager_->hasRegisterSensorCallback_ = true;
    foldScreenManager_->RegisterSensorCallback();
    // when hasRegisterSensorCallback_ is false
    foldScreenManager_->hasRegisterSensorCallback_ = false;
    foldScreenManager_->RegisterSensorCallback();
}

/*
 * @tc.name: UnRegisterSensorCallbackTest001
 * @tc.desc: Test UnRegisterSensorCallback
 * @tc.type: FUNC
 * @tc.require: issueIBBM19
 */
HWTEST_F(RSFoldScreenManagerTest, UnRegisterSensorCallbackTest001, TestSize.Level1)
{
    ASSERT_NE(foldScreenManager_, nullptr);
    // when hasRegisterSensorCallback_ is false
    foldScreenManager_->hasRegisterSensorCallback_ = false;
    foldScreenManager_->UnRegisterSensorCallback();
    // when hasRegisterSensorCallback_ is true
    foldScreenManager_->hasRegisterSensorCallback_ = true;
    foldScreenManager_->UnRegisterSensorCallback();
}

/*
 * @tc.name: OnBootCompleteTest001
 * @tc.desc: Test OnBootComplete when key is equal but value is not equal
 * @tc.type: FUNC
 * @tc.require: issueIBBM19
 */
HWTEST_F(RSFoldScreenManagerTest, OnBootCompleteTest001, TestSize.Level1)
{
    ASSERT_NE(foldScreenManager_, nullptr);
    string key = "bootevent.boot.completed";
    string value = "false";
    void* context = nullptr;
    foldScreenManager_->OnBootComplete(key.c_str(), value.c_str(), context);
}

/*
 * @tc.name: OnBootCompleteTest002
 * @tc.desc: Test OnBootComplete when key is not equal and value is not equal
 * @tc.type: FUNC
 * @tc.require: issueIBBM19
 */
HWTEST_F(RSFoldScreenManagerTest, OnBootCompleteTest002, TestSize.Level1)
{
    ASSERT_NE(foldScreenManager_, nullptr);
    string key = "bootevent.boot.uncompleted";
    string value = "false";
    void* context = nullptr;
    foldScreenManager_->OnBootComplete(key.c_str(), value.c_str(), context);
}

/*
 * @tc.name: OnBootCompleteTest003
 * @tc.desc: Test OnBootComplete when key is not equal but value is equal
 * @tc.type: FUNC
 * @tc.require: issueIBBM19
 */
HWTEST_F(RSFoldScreenManagerTest, OnBootCompleteTest003, TestSize.Level1)
{
    ASSERT_NE(foldScreenManager_, nullptr);
    string key = "bootevent.boot.uncompleted";
    string value = "true";
    void* context = nullptr;
    foldScreenManager_->OnBootComplete(key.c_str(), value.c_str(), context);
}

/*
 * @tc.name: OnBootCompleteTest004
 * @tc.desc: Test OnBootComplete when key is equal, value is equal and context is nullptr
 * @tc.type: FUNC
 * @tc.require: issueIBBM19
 */
HWTEST_F(RSFoldScreenManagerTest, OnBootCompleteTest004, TestSize.Level1)
{
    ASSERT_NE(foldScreenManager_, nullptr);
    string key = "bootevent.boot.completed";
    string value = "true";
    void* context = nullptr;
    foldScreenManager_->OnBootComplete(key.c_str(), value.c_str(), context);
}

/*
 * @tc.name: OnBootCompleteTest005
 * @tc.desc: Test OnBootComplete when key is equal, value is equal and context isn't nullptr
 * @tc.type: FUNC
 * @tc.require: issueIBBM19
 */
HWTEST_F(RSFoldScreenManagerTest, OnBootCompleteTest005, TestSize.Level1)
{
    ASSERT_NE(foldScreenManager_, nullptr);
    string key = "bootevent.boot.completed";
    string value = "true";
    void* context = static_cast<void*>(foldScreenManager_);
    foldScreenManager_->OnBootComplete(key.c_str(), value.c_str(), context);
}

/*
 * @tc.name: HandlePostureDataTest001
 * @tc.desc: Test HandlePostureData when event is nullptr
 * @tc.type: FUNC
 * @tc.require: issueIBBM19
 */
HWTEST_F(RSFoldScreenManagerTest, HandlePostureDataTest001, TestSize.Level1)
{
    ASSERT_NE(foldScreenManager_, nullptr);
    foldScreenManager_->HandlePostureData(nullptr);

    ASSERT_NE(foldScreenManager_, nullptr);
    auto event = std::make_shared<SensorEvent>();
    foldScreenManager_->HandlePostureData(event.get());
}

/*
 * @tc.name: HandlePostureDataTest003
 * @tc.desc: Test HandlePostureData when event dataLen < sizeof(PostureData)
 * @tc.type: FUNC
 * @tc.require: issueIBBM19
 */
HWTEST_F(RSFoldScreenManagerTest, HandlePostureDataTest003, TestSize.Level1)
{
    ASSERT_NE(foldScreenManager_, nullptr);
    auto data = std::make_shared<uint8_t>(1000);
    auto event = std::make_shared<SensorEvent>();
    event->data = data.get();
    foldScreenManager_->HandlePostureData(event.get());
}

/*
 * @tc.name: HandlePostureDataTest004
 * @tc.desc: Test HandlePostureData when event dataLen >= sizeof(PostureData)
 * @tc.type: FUNC
 * @tc.require: issueIBBM19
 */
HWTEST_F(RSFoldScreenManagerTest, HandlePostureDataTest004, TestSize.Level1)
{
    ASSERT_NE(foldScreenManager_, nullptr);
    auto data = std::make_shared<uint8_t>(1000);
    auto event = std::make_shared<SensorEvent>();
    event->data = data.get();
    event->dataLen = sizeof(data);
    foldScreenManager_->HandlePostureData(event.get());
}

/*
 * @tc.name: InitTest
 * @tc.desc: Test Init registers watcher, handles duplicate watch failure and boot completed path
 * @tc.type: FUNC
 */
HWTEST_F(RSFoldScreenManagerTest, InitTest, TestSize.Level1)
{
    ASSERT_NE(foldScreenManager_, nullptr);
    const std::string key = "bootevent.boot.completed";
    const std::string origin = OHOS::system::GetParameter(key, "false");
    OHOS::system::SetParameter(key, "false");
    foldScreenManager_->hasRegisterSensorCallback_ = false;
    EXPECT_NO_FATAL_FAILURE(foldScreenManager_->Init());
    EXPECT_NO_FATAL_FAILURE(foldScreenManager_->Init());
    RSSystemProperties::RemoveWatchSystemProperty(key.c_str(),
        &RSFoldScreenManager::OnBootComplete, foldScreenManager_);
    OHOS::system::SetParameter(key, "true");
    EXPECT_NO_FATAL_FAILURE(foldScreenManager_->Init());
    RSSystemProperties::RemoveWatchSystemProperty(key.c_str(),
        &RSFoldScreenManager::OnBootComplete, foldScreenManager_);
    OHOS::system::SetParameter(key, origin);
}

/*
 * @tc.name: SetExternalScreenIdTest
 * @tc.desc: Test SetExternalScreenId
 * @tc.type: FUNC
 * @tc.require: issueIBBM19
 */
HWTEST_F(RSFoldScreenManagerTest, SetExternalScreenIdTest, TestSize.Level1)
{
    ASSERT_NE(foldScreenManager_, nullptr);
    foldScreenManager_->externalScreenId_ = INVALID_SCREEN_ID;
    foldScreenManager_->SetExternalScreenId(0);
    foldScreenManager_->SetExternalScreenId(0);
    EXPECT_EQ(foldScreenManager_->externalScreenId_, 0);
}

HWTEST_F(RSFoldScreenManagerTest, CheckBootCompletedTest, TestSize.Level1)
{
    auto runner = OHOS::AppExecFwk::EventRunner::Create(false);
    ASSERT_NE(runner, nullptr);
    auto handler = std::make_shared<OHOS::AppExecFwk::EventHandler>(runner);
    auto manager = std::make_unique<RSFoldScreenManager>(*rsScreenPreprocessor_, handler);
    ASSERT_NE(manager, nullptr);

    const std::string key = "bootevent.boot.completed";
    const std::string origin = OHOS::system::GetParameter(key, "false");
    OHOS::system::SetParameter(key, "true");
    EXPECT_NO_FATAL_FAILURE(manager->CheckBootCompleted());
    OHOS::system::SetParameter(key, "false");
    EXPECT_NO_FATAL_FAILURE(manager->CheckBootCompleted());
    auto nullHandlerManager = std::make_unique<RSFoldScreenManager>(*rsScreenPreprocessor_, nullptr);
    EXPECT_NO_FATAL_FAILURE(nullHandlerManager->CheckBootCompleted());
    OHOS::system::SetParameter(key, origin);
}
} // namespace OHOS::Rosen
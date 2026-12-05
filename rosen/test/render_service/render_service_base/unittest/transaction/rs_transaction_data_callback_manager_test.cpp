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
#include "ipc_callbacks/rs_transaction_data_callback.h"
#include "platform/common/rs_log.h"
#include "rs_trace.h"
#include "transaction/rs_transaction_data_callback_manager.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace Rosen {

class TestCallback : public RSITransactionDataCallback {
public:
    bool called = false;
    uint64_t lastToken = 0;
    uint64_t lastTimeStamp = 0;

    void OnAfterProcess(uint64_t token, uint64_t timeStamp) override {
        called = true;
        lastToken = token;
        lastTimeStamp = timeStamp;
    }

    sptr<IRemoteObject> AsObject() override {
        return reinterpret_cast<IRemoteObject*>(this);
    }
};

class RSTransactionDataCallbackMock : public RSITransactionDataCallback {
public:
    RSTransactionDataCallbackMock() = default;
    ~RSTransactionDataCallbackMock() override = default;
    void OnAfterProcess(uint64_t token, uint64_t timeStamp) override
    {
        callCount_++;
        lastToken_ = token;
        lastTimeStamp_ = timeStamp;
    }
    sptr<IRemoteObject> AsObject() override
    {
        return nullptr;
    }

    int callCount_ = 0;
    uint64_t lastToken_ = 0;
    uint64_t lastTimeStamp_ = 0;
};

// Test suite definition
class RSTransactionDataCallbackManagerTest : public ::testing::Test {
public:
    void SetUp() override {
        manager = new RSTransactionDataCallbackManager();
    }

    void TearDown() override {
        delete manager;
    }

    RSTransactionDataCallbackManager* manager;
};

/**
* @tc.name : PushTransactionDataCallback001
 * @tc.desc: test
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSTransactionDataCallbackManagerTest, PushTransactionDataCallback001, TestSize.Level1) {
    uint64_t token = 123;
    uint64_t timeStamp = 456;
    pid_t callingPid = 12345;
    auto callback = new TestCallback();
    sptr<TestCallback> callbackPtr(callback);
    bool result = manager->PushTransactionDataCallback(token, timeStamp, callbackPtr, callingPid);
    EXPECT_TRUE(result);
    result = manager->PushTransactionDataCallback(token, timeStamp, callbackPtr, callingPid);
    EXPECT_FALSE(result);
    sptr<RSITransactionDataCallback> retrieved = manager->PopTransactionDataCallback(token, timeStamp, callingPid);
    EXPECT_NE(retrieved, nullptr);
    sptr<RSITransactionDataCallback> retrievedAgain = manager->PopTransactionDataCallback(token, timeStamp, callingPid);
    EXPECT_EQ(retrievedAgain, nullptr);
}

/**
* @tc.name : PopTransactionDataCallback001
 * @tc.desc: test
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSTransactionDataCallbackManagerTest, PopTransactionDataCallback001, TestSize.Level1) {
    uint64_t token = 456;
    uint64_t timeStamp = 789;
    pid_t callingPid = 12345;
    auto callback = new TestCallback();
    sptr<TestCallback> callbackPtr(callback);
    bool result = manager->PushTransactionDataCallback(token, timeStamp, callbackPtr, callingPid);
    EXPECT_TRUE(result);
    sptr<RSITransactionDataCallback> retrieved = manager->PopTransactionDataCallback(token, timeStamp, callingPid);
    EXPECT_NE(retrieved, nullptr);
    sptr<RSITransactionDataCallback> retrievedAgain = manager->PopTransactionDataCallback(token, timeStamp, callingPid);
    EXPECT_EQ(retrievedAgain, nullptr);
}

/**
* @tc.name : RegisterTransactionDataCallback001
 * @tc.desc: test
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSTransactionDataCallbackManagerTest, RegisterTransactionDataCallback001, TestSize.Level1) {
    uint64_t token = 123;
    uint64_t timeStamp = 456;
    pid_t callingPid = 12345;
    auto callback = new TestCallback();
    sptr<TestCallback> callbackPtr(callback);
    manager->RegisterTransactionDataCallback(token, timeStamp, callbackPtr, callingPid);
    manager->TriggerTransactionDataCallback(token, timeStamp, callingPid);
    EXPECT_TRUE(callback->called);
}

/**
* @tc.name : TriggerTransactionDataCallback001
 * @tc.desc: test
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSTransactionDataCallbackManagerTest, TriggerTransactionDataCallback001, TestSize.Level1) {
    uint64_t token = 456;
    uint64_t timeStamp = 789;
    pid_t callingPid = 12345;
    auto callback = new TestCallback();
    sptr<TestCallback> callbackPtr(callback);
    bool result = manager->PushTransactionDataCallback(token, timeStamp, callbackPtr, callingPid);
    EXPECT_TRUE(result);
    manager->RegisterTransactionDataCallback(token, timeStamp, callbackPtr, callingPid);
    sptr<RSITransactionDataCallback> retrieved = manager->PopTransactionDataCallback(token, timeStamp, callingPid);
    EXPECT_NE(retrieved, nullptr);
    manager->TriggerTransactionDataCallback(token, timeStamp, callingPid);
    EXPECT_FALSE(callback->called);
}

/**
 * @tc.name: TransactionChangedCallback
 * @tc.desc: Verify the TransactionChangedCallback
 * @tc.type:FUNC
 */
HWTEST_F(RSTransactionDataCallbackManagerTest, TestTransactionChangedCallback001, TestSize.Level1)
{
    system("param set sys.graphic.openTestModeTrace 0");
    const char* key = "sys.graphic.openTestModeTrace";
    const char* value = "0";
    RSTransactionDataCallbackManager::TransactionChangedCallback(key, value, nullptr);
    EXPECT_FALSE(RSTransactionDataCallbackManager::isDebugEnabled_);
}

/**
 * @tc.name: TransactionChangedCallback
 * @tc.desc: Verify the TransactionChangedCallback
 * @tc.type:FUNC
 */
HWTEST_F(RSTransactionDataCallbackManagerTest, TestTransactionChangedCallback002, TestSize.Level1)
{
    system("param set sys.graphic.openTestModeTrace 0");
    const char* key = "sys.graphic.openTestModeTrace";
    const char* value = "1";
    RSTransactionDataCallbackManager::TransactionChangedCallback(key, value, nullptr);
    EXPECT_FALSE(RSTransactionDataCallbackManager::isDebugEnabled_);
}

/**
 * @tc.name: TransactionChangedCallback
 * @tc.desc: Verify the TransactionChangedCallback
 * @tc.type:FUNC
 */
HWTEST_F(RSTransactionDataCallbackManagerTest, TestTransactionChangedCallback003, TestSize.Level1)
{
    system("param set sys.graphic.openTestModeTrace 0");
    const char* key = "wrong_key";
    const char* value = "0";
    RSTransactionDataCallbackManager::TransactionChangedCallback(key, value, nullptr);
    EXPECT_FALSE(RSTransactionDataCallbackManager::isDebugEnabled_);
}

/**
 * @tc.name: TriggerWithMatchedPidPopsEntry
 * @tc.desc: Trigger with the registered pid pops the entry and a second trigger does not call back
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSTransactionDataCallbackManagerTest, TriggerWithMatchedPidPopsEntry, TestSize.Level1)
{
    constexpr uint64_t token = 0xA001;
    constexpr uint64_t timeStamp = 0xB001;
    constexpr pid_t registerPid = 1001;
    auto& manager = RSTransactionDataCallbackManager::Instance();
    sptr<RSTransactionDataCallbackMock> callback = new RSTransactionDataCallbackMock();
    manager.RegisterTransactionDataCallback(token, timeStamp, callback, registerPid);
    manager.TriggerTransactionDataCallback(token, timeStamp, registerPid);
    EXPECT_EQ(callback->callCount_, 1);
    EXPECT_EQ(callback->lastToken_, token);
    EXPECT_EQ(callback->lastTimeStamp_, timeStamp);
    // the entry is erased after a successful trigger, so a second trigger does not call back
    manager.TriggerTransactionDataCallback(token, timeStamp, registerPid);
    EXPECT_EQ(callback->callCount_, 1);
}

/**
 * @tc.name: TriggerWithMismatchedPidKeepsEntry
 * @tc.desc: Trigger with a different positive pid does not call back and keeps the entry registered
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSTransactionDataCallbackManagerTest, TriggerWithMismatchedPidKeepsEntry, TestSize.Level1)
{
    constexpr uint64_t token = 0xA002;
    constexpr uint64_t timeStamp = 0xB002;
    constexpr pid_t registerPid = 1002;
    constexpr pid_t otherPid = 2002;
    auto& manager = RSTransactionDataCallbackManager::Instance();
    sptr<RSTransactionDataCallbackMock> callback = new RSTransactionDataCallbackMock();
    manager.RegisterTransactionDataCallback(token, timeStamp, callback, registerPid);
    // both pids are positive and different, the pop is rejected and the entry is kept
    manager.TriggerTransactionDataCallback(token, timeStamp, otherPid);
    EXPECT_EQ(callback->callCount_, 0);
    // the entry is still there, a trigger with the matching pid calls back
    manager.TriggerTransactionDataCallback(token, timeStamp, registerPid);
    EXPECT_EQ(callback->callCount_, 1);
    EXPECT_EQ(callback->lastToken_, token);
    EXPECT_EQ(callback->lastTimeStamp_, timeStamp);
}

/**
 * @tc.name: RegisterWithNonPositivePidFallback
 * @tc.desc: Entries registered with pid 0 or -1 skip the pid check and can be triggered by any pid
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSTransactionDataCallbackManagerTest, RegisterWithNonPositivePidFallback, TestSize.Level1)
{
    constexpr uint64_t tokenZeroPid = 0xA003;
    constexpr uint64_t tokenNegativePid = 0xA004;
    constexpr uint64_t timeStamp = 0xB003;
    constexpr pid_t triggerPid = 2003;
    auto& manager = RSTransactionDataCallbackManager::Instance();
    sptr<RSTransactionDataCallbackMock> callbackZeroPid = new RSTransactionDataCallbackMock();
    sptr<RSTransactionDataCallbackMock> callbackNegativePid = new RSTransactionDataCallbackMock();
    manager.RegisterTransactionDataCallback(tokenZeroPid, timeStamp, callbackZeroPid, 0);
    manager.RegisterTransactionDataCallback(tokenNegativePid, timeStamp, callbackNegativePid, -1);
    manager.TriggerTransactionDataCallback(tokenZeroPid, timeStamp, triggerPid);
    manager.TriggerTransactionDataCallback(tokenNegativePid, timeStamp, triggerPid);
    EXPECT_EQ(callbackZeroPid->callCount_, 1);
    EXPECT_EQ(callbackZeroPid->lastToken_, tokenZeroPid);
    EXPECT_EQ(callbackNegativePid->callCount_, 1);
    EXPECT_EQ(callbackNegativePid->lastToken_, tokenNegativePid);
}

/**
 * @tc.name: TriggerWithNonPositivePidFallback
 * @tc.desc: Trigger with pid 0 or -1 skips the pid check and pops the entry
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSTransactionDataCallbackManagerTest, TriggerWithNonPositivePidFallback, TestSize.Level1)
{
    constexpr uint64_t tokenZeroPid = 0xA005;
    constexpr uint64_t tokenNegativePid = 0xA006;
    constexpr uint64_t timeStamp = 0xB004;
    constexpr pid_t registerPid = 1004;
    auto& manager = RSTransactionDataCallbackManager::Instance();
    sptr<RSTransactionDataCallbackMock> callbackZeroPid = new RSTransactionDataCallbackMock();
    sptr<RSTransactionDataCallbackMock> callbackNegativePid = new RSTransactionDataCallbackMock();
    manager.RegisterTransactionDataCallback(tokenZeroPid, timeStamp, callbackZeroPid, registerPid);
    manager.RegisterTransactionDataCallback(tokenNegativePid, timeStamp, callbackNegativePid, registerPid);
    manager.TriggerTransactionDataCallback(tokenZeroPid, timeStamp, 0);
    manager.TriggerTransactionDataCallback(tokenNegativePid, timeStamp, -1);
    EXPECT_EQ(callbackZeroPid->callCount_, 1);
    EXPECT_EQ(callbackZeroPid->lastToken_, tokenZeroPid);
    EXPECT_EQ(callbackNegativePid->callCount_, 1);
    EXPECT_EQ(callbackNegativePid->lastToken_, tokenNegativePid);
}

/**
 * @tc.name: PushDuplicateKeyAndPopUnregisteredKey
 * @tc.desc: Push rejects a duplicated key and Pop returns nullptr for an unregistered key
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSTransactionDataCallbackManagerTest, PushDuplicateKeyAndPopUnregisteredKey, TestSize.Level1)
{
    constexpr uint64_t token = 0xA007;
    constexpr uint64_t timeStamp = 0xB005;
    constexpr uint64_t unknownToken = 0xA008;
    constexpr uint64_t unknownTimeStamp = 0xB006;
    constexpr pid_t registerPid = 1005;
    auto& manager = RSTransactionDataCallbackManager::Instance();
    sptr<RSTransactionDataCallbackMock> callback = new RSTransactionDataCallbackMock();
    EXPECT_TRUE(manager.PushTransactionDataCallback(token, timeStamp, callback, registerPid));
    // the same key cannot be pushed twice
    EXPECT_FALSE(manager.PushTransactionDataCallback(token, timeStamp, callback, registerPid));
    // popping an unregistered key returns nullptr without crashing
    EXPECT_EQ(manager.PopTransactionDataCallback(unknownToken, unknownTimeStamp, registerPid), nullptr);
    // the registered entry is still popped with the matching pid
    auto popped = manager.PopTransactionDataCallback(token, timeStamp, registerPid);
    ASSERT_NE(popped, nullptr);
    popped->OnAfterProcess(token, timeStamp);
    EXPECT_EQ(callback->callCount_, 1);
    EXPECT_EQ(callback->lastToken_, token);
    EXPECT_EQ(callback->lastTimeStamp_, timeStamp);
}
} // namespace Rosen
} // namespace OHOS
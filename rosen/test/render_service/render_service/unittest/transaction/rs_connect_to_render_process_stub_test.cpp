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
#include <iremote_stub.h>
#include <memory>
#include <message_option.h>
#include <message_parcel.h>

#include "core/rs_render_pipeline.h"
#include "platform/ohos/transaction/rs_iconnect_to_render_process_ipc_interface_code.h"
#include "platform/ohos/transaction/rs_irender_connection_token.h"
#include "transaction/rs_client_to_render_connection.h"
#include "transaction/rs_connect_to_render_process.h"
#include "transaction/zidl/rs_connect_to_render_process_stub.h"

namespace {
constexpr const uint64_t TEST_TOKEN_MASK_ID = 1000;
constexpr const uint64_t TEST_OTHER_TOKEN_MASK_ID = 2000;
}

namespace OHOS::Rosen {

class RSConnectToRenderProcessStubTestImpl : public RSConnectToRenderProcessStub {
public:
    RSConnectToRenderProcessStubTestImpl() = default;
    ~RSConnectToRenderProcessStubTestImpl() noexcept = default;

    std::pair<sptr<RSIClientToRenderConnection>, uint64_t> CreateRenderConnection(uint64_t tokenMaskId,
        const sptr<RSIConnectionToken>& token, bool needRefresh) override
    {
        return { nullptr, 0 };
    }

    bool RemoveConnection(uint64_t tokenMaskId) override
    {
        return false;
    }
};

/**
 * @brief Connection token whose death registration and death state are controlled by the test.
 *
 * IPC stubs always reject AddDeathRecipient, so the success and dead-object paths of
 * RSConnectToRenderProcess::CreateRenderConnection cannot be reached with a plain IRemoteStub.
 */
class RSConnectToRenderProcessTestToken : public IRemoteStub<RSIConnectionToken> {
public:
    explicit RSConnectToRenderProcessTestToken(bool deathRecipientResult = true, bool objectDead = false,
        int fireDeathOnCount = 0)
        : deathRecipientResult_(deathRecipientResult), objectDead_(objectDead),
          fireDeathOnCount_(fireDeathOnCount)
    {}
    ~RSConnectToRenderProcessTestToken() noexcept override = default;

    bool AddDeathRecipient(const sptr<IRemoteObject::DeathRecipient>& recipient) override
    {
        ++addDeathRecipientCount_;
        if (recipient != nullptr && fireDeathOnCount_ == addDeathRecipientCount_) {
            // Simulate IPC reporting the token death while the connection is still being published.
            recipient->OnRemoteDied(AsObject());
        }
        return deathRecipientResult_;
    }

    bool RemoveDeathRecipient(const sptr<IRemoteObject::DeathRecipient>& recipient) override
    {
        (void)recipient;
        return true;
    }

    bool AddRefreshRecipient(const sptr<IRemoteObject::RefreshRecipient>& recipient) override
    {
        (void)recipient;
        ++addRefreshRecipientCount_;
        return true;
    }

    bool IsObjectDead() const override
    {
        return objectDead_;
    }

    void SetObjectDead(bool objectDead)
    {
        objectDead_ = objectDead;
    }

    int addDeathRecipientCount_ = 0;
    int addRefreshRecipientCount_ = 0;

private:
    bool deathRecipientResult_ = false;
    bool objectDead_ = false;
    int fireDeathOnCount_ = 0;
};

class RSConnectToRenderProcessStubTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
};

void RSConnectToRenderProcessStubTest::SetUpTestCase() {}
void RSConnectToRenderProcessStubTest::TearDownTestCase() {}
void RSConnectToRenderProcessStubTest::SetUp() {}
void RSConnectToRenderProcessStubTest::TearDown() {}

/**
 * @tc.name: OnRemoteRequestInvalidInterfaceTokenTest
 * @tc.desc: Test OnRemoteRequest with invalid interface token
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSConnectToRenderProcessStubTest, OnRemoteRequestInvalidInterfaceTokenTest,
    testing::ext::TestSize.Level1)
{
    RSConnectToRenderProcessStubTestImpl stub;
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(u"invalid.token");
    uint32_t code = static_cast<uint32_t>(RSIConnectToRenderProcessInterfaceCode::CREATE_CONNECTION);
    int res = stub.OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(res, ERR_INVALID_STATE);
}

/**
 * @tc.name: OnRemoteRequestCreateConnectionInvalidTokenMaskIdTest
 * @tc.desc: Test CREATE_CONNECTION with invalid tokenMaskId (0)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSConnectToRenderProcessStubTest, OnRemoteRequestCreateConnectionInvalidTokenMaskIdTest,
    testing::ext::TestSize.Level1)
{
    RSConnectToRenderProcessStubTestImpl stub;
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIConnectToRenderProcess::GetDescriptor());
    data.WriteUint64(0);
    uint32_t code = static_cast<uint32_t>(RSIConnectToRenderProcessInterfaceCode::CREATE_CONNECTION);
    int res = stub.OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(res, ERR_INVALID_STATE);
}

/**
 * @tc.name: OnRemoteRequestCreateConnectionNullRemoteObjTest
 * @tc.desc: Test CREATE_CONNECTION with null remote object
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSConnectToRenderProcessStubTest, OnRemoteRequestCreateConnectionNullRemoteObjTest,
    testing::ext::TestSize.Level1)
{
    RSConnectToRenderProcessStubTestImpl stub;
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIConnectToRenderProcess::GetDescriptor());
    data.WriteUint64(TEST_TOKEN_MASK_ID);
    uint32_t code = static_cast<uint32_t>(RSIConnectToRenderProcessInterfaceCode::CREATE_CONNECTION);
    int res = stub.OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(res, ERR_NULL_OBJECT);
}

/**
 * @tc.name: OnRemoteRequestCreateConnectionNonProxyObjectTest
 * @tc.desc: Test CREATE_CONNECTION with non-proxy remote object
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSConnectToRenderProcessStubTest, OnRemoteRequestCreateConnectionNonProxyObjectTest,
    testing::ext::TestSize.Level1)
{
    RSConnectToRenderProcessStubTestImpl stub;
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIConnectToRenderProcess::GetDescriptor());
    data.WriteUint64(TEST_TOKEN_MASK_ID);
    sptr<IRemoteObject> nonProxyObj = new RSConnectToRenderProcessStubTestImpl();
    data.WriteRemoteObject(nonProxyObj);
    uint32_t code = static_cast<uint32_t>(RSIConnectToRenderProcessInterfaceCode::CREATE_CONNECTION);
    int res = stub.OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(res, ERR_UNKNOWN_OBJECT);
}

/**
 * @tc.name: OnRemoteRequestRemoveConnectionInvalidTokenMaskIdTest
 * @tc.desc: Test REMOVE_CONNECTION with invalid tokenMaskId (0)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSConnectToRenderProcessStubTest, OnRemoteRequestRemoveConnectionInvalidTokenMaskIdTest,
    testing::ext::TestSize.Level1)
{
    RSConnectToRenderProcessStubTestImpl stub;
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIConnectToRenderProcess::GetDescriptor());
    data.WriteUint64(0);
    uint32_t code = static_cast<uint32_t>(RSIConnectToRenderProcessInterfaceCode::REMOVE_CONNECTION);
    int res = stub.OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(res, ERR_UNKNOWN_OBJECT);
}

/**
 * @tc.name: OnRemoteRequestDefaultCaseTest
 * @tc.desc: Test OnRemoteRequest with unknown code falls through to IPCObjectStub
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSConnectToRenderProcessStubTest, OnRemoteRequestDefaultCaseTest,
    testing::ext::TestSize.Level1)
{
    RSConnectToRenderProcessStubTestImpl stub;
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(RSIConnectToRenderProcess::GetDescriptor());
    uint32_t code = 9999;
    int res = stub.OnRemoteRequest(code, data, reply, option);
    EXPECT_NE(res, ERR_NONE);
}

/**
 * @tc.name: CreateRenderConnectionNullTokenTest
 * @tc.desc: Test CreateRenderConnection rejects a null token before touching the pipeline
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSConnectToRenderProcessStubTest, CreateRenderConnectionNullTokenTest, testing::ext::TestSize.Level1)
{
    RSConnectToRenderProcess connectToRenderProcess(sptr<RSRenderPipelineAgent>::MakeSptr(nullptr));
    auto result = connectToRenderProcess.CreateRenderConnection(TEST_TOKEN_MASK_ID, nullptr, true);
    EXPECT_EQ(result.first.GetRefPtr(), nullptr);
    EXPECT_EQ(result.second, INVALID_TOKEN_MASK_ID);
}

/**
 * @tc.name: CreateRenderConnectionDeathRecipientFailureTest
 * @tc.desc: Test a token that cannot register a death recipient is never published for the pid
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSConnectToRenderProcessStubTest, CreateRenderConnectionDeathRecipientFailureTest,
    testing::ext::TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> pipeline = std::make_shared<RSRenderPipeline>();
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(pipeline);
    RSConnectToRenderProcess connectToRenderProcess(agent);
    sptr<RSConnectToRenderProcessTestToken> token = new RSConnectToRenderProcessTestToken(false);

    auto result = connectToRenderProcess.CreateRenderConnection(TEST_TOKEN_MASK_ID, token, false);
    EXPECT_EQ(result.first.GetRefPtr(), nullptr);
    EXPECT_EQ(result.second, INVALID_TOKEN_MASK_ID);
    EXPECT_EQ(token->addDeathRecipientCount_, 1);
    EXPECT_EQ(token->addRefreshRecipientCount_, 0);
    EXPECT_EQ(agent->FindClientToRenderConnection(connectToRenderProcess.GetCallingPid()).first.GetRefPtr(), nullptr);
}

/**
 * @tc.name: CreateRenderConnectionDiscardedBeforeActivateTest
 * @tc.desc: Test a token that dies during registration discards the new connection instead of publishing it
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSConnectToRenderProcessStubTest, CreateRenderConnectionDiscardedBeforeActivateTest,
    testing::ext::TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> pipeline = std::make_shared<RSRenderPipeline>();
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(pipeline);
    RSConnectToRenderProcess connectToRenderProcess(agent);
    // The token reports its death while the first registration call is still running. Cleanup is immediate because
    // the delayed resource handler created by the production code starts disabled, so Activate() must refuse.
    sptr<RSConnectToRenderProcessTestToken> token = new RSConnectToRenderProcessTestToken(true, false, 1);
    pid_t remotePid = connectToRenderProcess.GetCallingPid();

    auto result = connectToRenderProcess.CreateRenderConnection(TEST_TOKEN_MASK_ID, token, true);
    EXPECT_EQ(result.first.GetRefPtr(), nullptr);
    EXPECT_EQ(result.second, INVALID_TOKEN_MASK_ID);
    EXPECT_EQ(token->addDeathRecipientCount_, 1);
    EXPECT_EQ(token->addRefreshRecipientCount_, 0);
    EXPECT_EQ(agent->FindClientToRenderConnection(remotePid).first.GetRefPtr(), nullptr);

    pipeline = nullptr;
}

/**
 * @tc.name: CreateRenderConnectionSuccessTest
 * @tc.desc: Test a new connection with refresh registration is published for the pid
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSConnectToRenderProcessStubTest, CreateRenderConnectionSuccessTest, testing::ext::TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> pipeline = std::make_shared<RSRenderPipeline>();
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(pipeline);
    RSConnectToRenderProcess connectToRenderProcess(agent);
    sptr<RSConnectToRenderProcessTestToken> token = new RSConnectToRenderProcessTestToken(true);
    pid_t remotePid = connectToRenderProcess.GetCallingPid();

    auto result = connectToRenderProcess.CreateRenderConnection(TEST_TOKEN_MASK_ID, token, true);
    ASSERT_NE(result.first, nullptr);
    EXPECT_EQ(result.second, TEST_TOKEN_MASK_ID);
    EXPECT_EQ(token->addRefreshRecipientCount_, 1);
    EXPECT_EQ(agent->FindClientToRenderConnection(remotePid).first.GetRefPtr(), result.first.GetRefPtr());

    // Drop the pipeline first so the published connection has no PID state left to clean on destruction.
    pipeline = nullptr;
    EXPECT_EQ(agent->FindClientToRenderConnection(remotePid).first.GetRefPtr(), nullptr);
}

/**
 * @tc.name: CreateRenderConnectionDuplicateReuseTest
 * @tc.desc: Test a duplicate render connection reuses the published entry and stays unpublished
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSConnectToRenderProcessStubTest, CreateRenderConnectionDuplicateReuseTest,
    testing::ext::TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> pipeline = std::make_shared<RSRenderPipeline>();
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(pipeline);
    RSConnectToRenderProcess connectToRenderProcess(agent);
    sptr<RSConnectToRenderProcessTestToken> firstToken = new RSConnectToRenderProcessTestToken(true);
    sptr<RSConnectToRenderProcessTestToken> secondToken = new RSConnectToRenderProcessTestToken(true);

    auto first = connectToRenderProcess.CreateRenderConnection(TEST_TOKEN_MASK_ID, firstToken, false);
    ASSERT_NE(first.first, nullptr);
    EXPECT_EQ(firstToken->addRefreshRecipientCount_, 0);

    auto second = connectToRenderProcess.CreateRenderConnection(TEST_OTHER_TOKEN_MASK_ID, secondToken, true);
    ASSERT_NE(second.first, nullptr);
    EXPECT_EQ(second.first.GetRefPtr(), first.first.GetRefPtr());
    EXPECT_EQ(second.second, TEST_TOKEN_MASK_ID);
    // The discarded duplicate must not register a refresh recipient for the published connection.
    EXPECT_EQ(secondToken->addRefreshRecipientCount_, 0);

    pipeline = nullptr;
}

/**
 * @tc.name: CreateRenderConnectionDeadDuplicateTokenTest
 * @tc.desc: Test a dead duplicate token keeps the connection already published for the pid
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSConnectToRenderProcessStubTest, CreateRenderConnectionDeadDuplicateTokenTest,
    testing::ext::TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> pipeline = std::make_shared<RSRenderPipeline>();
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(pipeline);
    RSConnectToRenderProcess connectToRenderProcess(agent);
    sptr<RSConnectToRenderProcessTestToken> publishedToken = new RSConnectToRenderProcessTestToken(true);
    pid_t remotePid = connectToRenderProcess.GetCallingPid();

    auto published = connectToRenderProcess.CreateRenderConnection(TEST_TOKEN_MASK_ID, publishedToken, false);
    ASSERT_NE(published.first, nullptr);

    // The duplicate owns another token, so its rollback must not remove the entry of the published connection.
    sptr<RSConnectToRenderProcessTestToken> deadToken = new RSConnectToRenderProcessTestToken(true, true);
    auto duplicate = connectToRenderProcess.CreateRenderConnection(TEST_OTHER_TOKEN_MASK_ID, deadToken, false);
    EXPECT_EQ(duplicate.first.GetRefPtr(), nullptr);
    EXPECT_EQ(duplicate.second, INVALID_TOKEN_MASK_ID);
    auto found = agent->FindClientToRenderConnection(remotePid);
    EXPECT_EQ(found.first.GetRefPtr(), published.first.GetRefPtr());
    EXPECT_EQ(found.second, TEST_TOKEN_MASK_ID);

    pipeline = nullptr;
}

/**
 * @tc.name: CreateRenderConnectionDeadTokenTest
 * @tc.desc: Test a token that died while publishing is removed again instead of being returned
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSConnectToRenderProcessStubTest, CreateRenderConnectionDeadTokenTest, testing::ext::TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> pipeline = std::make_shared<RSRenderPipeline>();
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(pipeline);
    RSConnectToRenderProcess connectToRenderProcess(agent);
    sptr<RSConnectToRenderProcessTestToken> token = new RSConnectToRenderProcessTestToken(true, true);
    pid_t remotePid = connectToRenderProcess.GetCallingPid();

    auto result = connectToRenderProcess.CreateRenderConnection(TEST_TOKEN_MASK_ID, token, false);
    EXPECT_EQ(result.first.GetRefPtr(), nullptr);
    EXPECT_EQ(result.second, INVALID_TOKEN_MASK_ID);
    EXPECT_EQ(agent->FindClientToRenderConnection(remotePid).first.GetRefPtr(), nullptr);
    // The dead connection was already removed during publication.
    EXPECT_FALSE(agent->RemoveConnection(remotePid, token));

    pipeline = nullptr;
}

/**
 * @tc.name: CreateRenderConnectionRejectsPublishingEntryTest
 * @tc.desc: Test a concurrent creator cannot reuse an unpublished entry
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSConnectToRenderProcessStubTest, CreateRenderConnectionRejectsPublishingEntryTest,
    testing::ext::TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> pipeline = std::make_shared<RSRenderPipeline>();
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(pipeline);
    RSConnectToRenderProcess connectToRenderProcess(agent);
    sptr<RSConnectToRenderProcessTestToken> pendingToken = new RSConnectToRenderProcessTestToken(true);
    sptr<RSClientToRenderConnection> pending =
        new RSClientToRenderConnection(connectToRenderProcess.GetCallingPid(), agent, pendingToken->AsObject());
    pending->MarkAsUnpublished();
    pid_t remotePid = connectToRenderProcess.GetCallingPid();
    auto added = agent->AddConnection(remotePid, TEST_TOKEN_MASK_ID, pendingToken->AsObject(), pending);
    ASSERT_EQ(added.first.GetRefPtr(), pending.GetRefPtr());

    sptr<RSConnectToRenderProcessTestToken> secondToken = new RSConnectToRenderProcessTestToken(true);
    auto result = connectToRenderProcess.CreateRenderConnection(TEST_OTHER_TOKEN_MASK_ID, secondToken, false);
    EXPECT_EQ(result.first.GetRefPtr(), nullptr);
    EXPECT_EQ(connectToRenderProcess.FindClientToRenderConnection().first.GetRefPtr(), nullptr);

    pending->MarkAsPublished();
    auto found = connectToRenderProcess.FindClientToRenderConnection();
    EXPECT_EQ(found.first.GetRefPtr(), pending.GetRefPtr());
    EXPECT_TRUE(agent->RemoveConnection(remotePid, pendingToken));
    pending->MarkAsDiscarded();
    pipeline = nullptr;
}

/**
 * @tc.name: CreateRenderConnectionRejectsDeadPublishedTokenTest
 * @tc.desc: Test a new token cannot reuse an old connection whose token has died
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSConnectToRenderProcessStubTest, CreateRenderConnectionRejectsDeadPublishedTokenTest,
    testing::ext::TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> pipeline = std::make_shared<RSRenderPipeline>();
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(pipeline);
    RSConnectToRenderProcess connectToRenderProcess(agent);
    sptr<RSConnectToRenderProcessTestToken> publishedToken = new RSConnectToRenderProcessTestToken(true);
    pid_t remotePid = connectToRenderProcess.GetCallingPid();
    auto published = connectToRenderProcess.CreateRenderConnection(TEST_TOKEN_MASK_ID, publishedToken, false);
    ASSERT_NE(published.first, nullptr);
    publishedToken->SetObjectDead(true);

    sptr<RSConnectToRenderProcessTestToken> secondToken = new RSConnectToRenderProcessTestToken(true);
    auto result = connectToRenderProcess.CreateRenderConnection(TEST_OTHER_TOKEN_MASK_ID, secondToken, false);
    EXPECT_EQ(result.first.GetRefPtr(), nullptr);
    EXPECT_EQ(connectToRenderProcess.FindClientToRenderConnection().first.GetRefPtr(), nullptr);
    EXPECT_EQ(agent->FindClientToRenderConnection(remotePid).first.GetRefPtr(), published.first.GetRefPtr());
    EXPECT_TRUE(agent->RemoveConnection(remotePid, publishedToken));
    static_cast<RSClientToRenderConnection*>(published.first.GetRefPtr())->MarkAsDiscarded();
    pipeline = nullptr;
}

/**
 * @tc.name: CreateRenderConnectionRejectsCleanedEntryTest
 * @tc.desc: Test a new token cannot reuse a connection after its cleanup has started
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSConnectToRenderProcessStubTest, CreateRenderConnectionRejectsCleanedEntryTest,
    testing::ext::TestSize.Level1)
{
    std::shared_ptr<RSRenderPipeline> pipeline = std::make_shared<RSRenderPipeline>();
    sptr<RSRenderPipelineAgent> agent = sptr<RSRenderPipelineAgent>::MakeSptr(pipeline);
    RSConnectToRenderProcess connectToRenderProcess(agent);
    sptr<RSConnectToRenderProcessTestToken> publishedToken = new RSConnectToRenderProcessTestToken(true);
    pid_t remotePid = connectToRenderProcess.GetCallingPid();
    auto published = connectToRenderProcess.CreateRenderConnection(TEST_TOKEN_MASK_ID, publishedToken, false);
    ASSERT_NE(published.first, nullptr);
    auto publishedConn = static_cast<RSClientToRenderConnection*>(published.first.GetRefPtr());
    publishedConn->MarkAsDiscarded();

    sptr<RSConnectToRenderProcessTestToken> secondToken = new RSConnectToRenderProcessTestToken(true);
    auto result = connectToRenderProcess.CreateRenderConnection(TEST_OTHER_TOKEN_MASK_ID, secondToken, false);
    EXPECT_EQ(result.first.GetRefPtr(), nullptr);
    EXPECT_EQ(connectToRenderProcess.FindClientToRenderConnection().first.GetRefPtr(), nullptr);
    EXPECT_EQ(agent->FindClientToRenderConnection(remotePid).first.GetRefPtr(), published.first.GetRefPtr());
    EXPECT_TRUE(agent->RemoveConnection(remotePid, publishedToken));
    pipeline = nullptr;
}

} // namespace OHOS::Rosen

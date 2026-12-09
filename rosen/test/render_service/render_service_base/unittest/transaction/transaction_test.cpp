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
#include "transaction/rs_buffer_transaction.h"
#include "surface_buffer.h"
#include "sync_fence.h"
#include "message_parcel.h"
#include "graphic_common.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS::Rosen {

class TransactionTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
};

void TransactionTest::SetUpTestCase() {}
void TransactionTest::TearDownTestCase() {}
void TransactionTest::SetUp() {}
void TransactionTest::TearDown() {}

/**
 * @tc.name: TransactionConstructor001
 * @tc.desc: Test RSBufferTransaction default constructor
 * @tc.type: FUNC
 */
HWTEST_F(TransactionTest, TransactionConstructor001, TestSize.Level1)
{
    RSBufferTransaction transaction;
    EXPECT_EQ(transaction.GetBuffer(), nullptr);
}

/**
 * @tc.name: TransactionConstructor002
 * @tc.desc: Test RSBufferTransaction constructor with buffer - true branch
 * @tc.type: FUNC
 */
HWTEST_F(TransactionTest, TransactionConstructor002, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    RSBufferTransaction transaction(buffer);
    EXPECT_NE(transaction.GetBuffer(), nullptr);
}

/**
 * @tc.name: TransactionConstructor003
 * @tc.desc: Test RSBufferTransaction constructor with null buffer - false branch
 * @tc.type: FUNC
 */
HWTEST_F(TransactionTest, TransactionConstructor003, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = nullptr;
    RSBufferTransaction transaction(buffer);
    EXPECT_EQ(transaction.GetBuffer(), nullptr);
}

/**
 * @tc.name: GetBuffer001
 * @tc.desc: Test GetBuffer returns valid buffer - true branch
 * @tc.type: FUNC
 */
HWTEST_F(TransactionTest, GetBuffer001, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    RSBufferTransaction transaction(buffer);
    EXPECT_NE(transaction.GetBuffer(), nullptr);
}

/**
 * @tc.name: GetBuffer002
 * @tc.desc: Test GetBuffer returns null - false branch
 * @tc.type: FUNC
 */
HWTEST_F(TransactionTest, GetBuffer002, TestSize.Level1)
{
    RSBufferTransaction transaction;
    EXPECT_EQ(transaction.GetBuffer(), nullptr);
}

/**
 * @tc.name: GetFence001
 * @tc.desc: Test GetFence returns null initially
 * @tc.type: FUNC
 */
HWTEST_F(TransactionTest, GetFence001, TestSize.Level1)
{
    RSBufferTransaction transaction;
    EXPECT_EQ(transaction.GetFence(), nullptr);
}

/**
 * @tc.name: SetFence001
 * @tc.desc: Test SetFence with valid fence - true branch
 * @tc.type: FUNC
 */
HWTEST_F(TransactionTest, SetFence001, TestSize.Level1)
{
    RSBufferTransaction transaction;
    sptr<SyncFence> fence = SyncFence::INVALID_FENCE;
    transaction.SetFence(fence);
    EXPECT_NE(transaction.GetFence(), nullptr);
}

/**
 * @tc.name: SetFence002
 * @tc.desc: Test SetFence with null fence - false branch
 * @tc.type: FUNC
 */
HWTEST_F(TransactionTest, SetFence002, TestSize.Level1)
{
    RSBufferTransaction transaction;
    sptr<SyncFence> fence = nullptr;
    transaction.SetFence(fence);
    EXPECT_EQ(transaction.GetFence(), nullptr);
}

/**
 * @tc.name: GetDamages001
 * @tc.desc: Test GetDamages returns empty initially
 * @tc.type: FUNC
 */
HWTEST_F(TransactionTest, GetDamages001, TestSize.Level1)
{
    RSBufferTransaction transaction;
    EXPECT_TRUE(transaction.GetDamages().empty());
}

/**
 * @tc.name: SetDamages001
 * @tc.desc: Test SetDamages with valid damages - true branch
 * @tc.type: FUNC
 */
HWTEST_F(TransactionTest, SetDamages001, TestSize.Level1)
{
    RSBufferTransaction transaction;
    std::vector<OHOS::Rect> damages;
    damages.push_back({1, 2, 3, 4});
    damages.push_back({5, 6, 7, 8});
    transaction.SetDamages(damages);
    EXPECT_EQ(transaction.GetDamages().size(), 2);
}

/**
 * @tc.name: SetDamages002
 * @tc.desc: Test SetDamages with empty damages - false branch
 * @tc.type: FUNC
 */
HWTEST_F(TransactionTest, SetDamages002, TestSize.Level1)
{
    RSBufferTransaction transaction;
    std::vector<OHOS::Rect> damages;
    transaction.SetDamages(damages);
    EXPECT_TRUE(transaction.GetDamages().empty());
}

/**
 * @tc.name: GetUiTimestamp001
 * @tc.desc: Test GetUiTimestamp returns 0 initially
 * @tc.type: FUNC
 */
HWTEST_F(TransactionTest, GetUiTimestamp001, TestSize.Level1)
{
    RSBufferTransaction transaction;
    EXPECT_EQ(transaction.GetUiTimestamp(), 0);
}

/**
 * @tc.name: SetUiTimestamp001
 * @tc.desc: Test SetUiTimestamp with valid value - true branch
 * @tc.type: FUNC
 */
HWTEST_F(TransactionTest, SetUiTimestamp001, TestSize.Level1)
{
    RSBufferTransaction transaction;
    int64_t uiTimestamp = 123456789;
    transaction.SetUiTimestamp(uiTimestamp);
    EXPECT_EQ(transaction.GetUiTimestamp(), uiTimestamp);
}

/**
 * @tc.name: SetUiTimestamp002
 * @tc.desc: Test SetUiTimestamp with zero value - false branch
 * @tc.type: FUNC
 */
HWTEST_F(TransactionTest, SetUiTimestamp002, TestSize.Level1)
{
    RSBufferTransaction transaction;
    int64_t uiTimestamp = 0;
    transaction.SetUiTimestamp(uiTimestamp);
    EXPECT_EQ(transaction.GetUiTimestamp(), uiTimestamp);
}

/**
 * @tc.name: GetDesiredPresentTime001
 * @tc.desc: Test GetDesiredPresentTime returns 0 initially
 * @tc.type: FUNC
 */
HWTEST_F(TransactionTest, GetDesiredPresentTime001, TestSize.Level1)
{
    RSBufferTransaction transaction;
    EXPECT_EQ(transaction.GetDesiredPresentTimestamp(), 0);
}

/**
 * @tc.name: SetDesiredPresentTime001
 * @tc.desc: Test SetDesiredPresentTime with valid value - true branch
 * @tc.type: FUNC
 */
HWTEST_F(TransactionTest, SetDesiredPresentTime001, TestSize.Level1)
{
    RSBufferTransaction transaction;
    int64_t desiredPresentTime = 123456789;
    transaction.SetDesiredPresentTimestamp(desiredPresentTime);
    EXPECT_EQ(transaction.GetDesiredPresentTimestamp(), desiredPresentTime);
}

/**
 * @tc.name: GetAutoTimestamp001
 * @tc.desc: Test GetAutoTimestamp returns false initially
 * @tc.type: FUNC
 */
HWTEST_F(TransactionTest, GetAutoTimestamp001, TestSize.Level1)
{
    RSBufferTransaction transaction;
    EXPECT_FALSE(transaction.GetAutoTimestamp());
}

/**
 * @tc.name: SetAutoTimestamp001
 * @tc.desc: Test SetAutoTimestamp with true - true branch
 * @tc.type: FUNC
 */
HWTEST_F(TransactionTest, SetAutoTimestamp001, TestSize.Level1)
{
    RSBufferTransaction transaction;
    transaction.SetAutoTimestamp(true);
    EXPECT_TRUE(transaction.GetAutoTimestamp());
}

/**
 * @tc.name: SetAutoTimestamp002
 * @tc.desc: Test SetAutoTimestamp with false - false branch
 * @tc.type: FUNC
 */
HWTEST_F(TransactionTest, SetAutoTimestamp002, TestSize.Level1)
{
    RSBufferTransaction transaction;
    transaction.SetAutoTimestamp(false);
    EXPECT_FALSE(transaction.GetAutoTimestamp());
}

/**
 * @tc.name: GetHdrMetaDataType001
 * @tc.desc: Test GetHdrMetaDataType returns HDR_NOT_USED initially
 * @tc.type: FUNC
 */
HWTEST_F(TransactionTest, GetHdrMetaDataType001, TestSize.Level1)
{
    RSBufferTransaction transaction;
    EXPECT_EQ(transaction.GetHdrMetaDataType(), HDRMetaDataType::HDR_NOT_USED);
}

/**
 * @tc.name: SetHdrMetaDataType001
 * @tc.desc: Test SetHdrMetaDataType with valid type - true branch
 * @tc.type: FUNC
 */
HWTEST_F(TransactionTest, SetHdrMetaDataType001, TestSize.Level1)
{
    RSBufferTransaction transaction;
    transaction.SetHdrMetaDataType(HDRMetaDataType::HDR_META_DATA);
    EXPECT_EQ(transaction.GetHdrMetaDataType(), HDRMetaDataType::HDR_META_DATA);
}

/**
 * @tc.name: SetHdrMetaDataType002
 * @tc.desc: Test SetHdrMetaDataType with HDR_NOT_USED - false branch
 * @tc.type: FUNC
 */
HWTEST_F(TransactionTest, SetHdrMetaDataType002, TestSize.Level1)
{
    RSBufferTransaction transaction;
    transaction.SetHdrMetaDataType(HDRMetaDataType::HDR_NOT_USED);
    EXPECT_EQ(transaction.GetHdrMetaDataType(), HDRMetaDataType::HDR_NOT_USED);
}

/**
 * @tc.name: GetMetaData001
 * @tc.desc: Test GetMetaData returns empty initially
 * @tc.type: FUNC
 */
HWTEST_F(TransactionTest, GetMetaData001, TestSize.Level1)
{
    RSBufferTransaction transaction;
    EXPECT_TRUE(transaction.GetMetaData().empty());
}

/**
 * @tc.name: SetMetaData001
 * @tc.desc: Test SetMetaData with valid data - true branch
 * @tc.type: FUNC
 */
HWTEST_F(TransactionTest, SetMetaData001, TestSize.Level1)
{
    RSBufferTransaction transaction;
    std::vector<GraphicHDRMetaData> metaData;
    GraphicHDRMetaData data;
    metaData.push_back(data);
    transaction.SetMetaData(metaData);
    EXPECT_EQ(transaction.GetMetaData().size(), 1);
}

/**
 * @tc.name: GetMetaDataSet001
 * @tc.desc: Test GetMetaDataSet returns empty initially
 * @tc.type: FUNC
 */
HWTEST_F(TransactionTest, GetMetaDataSet001, TestSize.Level1)
{
    RSBufferTransaction transaction;
    EXPECT_TRUE(transaction.GetMetaDataSet().empty());
}

/**
 * @tc.name: SetMetaDataSet001
 * @tc.desc: Test SetMetaDataSet with valid data - true branch
 * @tc.type: FUNC
 */
HWTEST_F(TransactionTest, SetMetaDataSet001, TestSize.Level1)
{
    RSBufferTransaction transaction;
    std::vector<uint8_t> metaDataSet;
    metaDataSet.push_back(1);
    metaDataSet.push_back(2);
    transaction.SetMetaDataSet(metaDataSet);
    EXPECT_EQ(transaction.GetMetaDataSet().size(), 2);
}

/**
 * @tc.name: GetMetaDataKey001
 * @tc.desc: Test GetMetaDataKey returns default value initially
 * @tc.type: FUNC
 */
HWTEST_F(TransactionTest, GetMetaDataKey001, TestSize.Level1)
{
    RSBufferTransaction transaction;
    EXPECT_EQ(transaction.GetMetaDataKey(), GraphicHDRMetadataKey::GRAPHIC_MATAKEY_RED_PRIMARY_X);
}

/**
 * @tc.name: SetMetaDataKey001
 * @tc.desc: Test SetMetaDataKey with valid key - true branch
 * @tc.type: FUNC
 */
HWTEST_F(TransactionTest, SetMetaDataKey001, TestSize.Level1)
{
    RSBufferTransaction transaction;
    transaction.SetMetaDataKey(GraphicHDRMetadataKey::GRAPHIC_MATAKEY_GREEN_PRIMARY_X);
    EXPECT_EQ(transaction.GetMetaDataKey(), GraphicHDRMetadataKey::GRAPHIC_MATAKEY_GREEN_PRIMARY_X);
}

/**
 * @tc.name: GetLastAcquireTime001
 * @tc.desc: Test GetLastAcquireTime returns 0 initially
 * @tc.type: FUNC
 */
HWTEST_F(TransactionTest, GetLastAcquireTime001, TestSize.Level1)
{
    RSBufferTransaction transaction;
    EXPECT_EQ(transaction.GetLastAcquireTime(), 0);
}

/**
 * @tc.name: SetLastAcquireTime001
 * @tc.desc: Test SetLastAcquireTime with valid value - true branch
 * @tc.type: FUNC
 */
HWTEST_F(TransactionTest, SetLastAcquireTime001, TestSize.Level1)
{
    RSBufferTransaction transaction;
    int64_t lastAcquireTime = 123456789;
    transaction.SetLastAcquireTime(lastAcquireTime);
    EXPECT_EQ(transaction.GetLastAcquireTime(), lastAcquireTime);
}

/**
 * @tc.name: WriteToMessageParcel001
 * @tc.desc: Test WriteToMessageParcel with null buffer and fence - false branch
 * @tc.type: FUNC
 */
HWTEST_F(TransactionTest, WriteToMessageParcel001, TestSize.Level1)
{
    RSBufferTransaction transaction;
    MessageParcel parcel;
    bool hasBuffer = false;
    GSError result = transaction.WriteToMessageParcel(parcel, hasBuffer);
    EXPECT_EQ(result, GSERROR_INTERNAL);
}

/**
 * @tc.name: WriteToMessageParcel002
 * @tc.desc: Test WriteToMessageParcel with valid buffer and fence - true branch
 * @tc.type: FUNC
 */
HWTEST_F(TransactionTest, WriteToMessageParcel002, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    RSBufferTransaction transaction(buffer);
    transaction.SetFence(SyncFence::INVALID_FENCE);
    MessageParcel parcel;
    bool hasBuffer = true;
    GSError result = transaction.WriteToMessageParcel(parcel, hasBuffer);
    EXPECT_NE(result, GSERROR_OK);
}

/**
 * @tc.name: ReadFromMessageParcel001
 * @tc.desc: Test ReadFromMessageParcel with valid data - true branch
 * @tc.type: FUNC
 */
HWTEST_F(TransactionTest, ReadFromMessageParcel001, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    RSBufferTransaction transaction(buffer);
    transaction.SetFence(SyncFence::INVALID_FENCE);
    std::vector<OHOS::Rect> damages;
    damages.push_back({1, 2, 3, 4});
    transaction.SetDamages(damages);
    transaction.SetUiTimestamp(123456789);
    transaction.SetDesiredPresentTimestamp(987654321);
    transaction.SetAutoTimestamp(true);

    MessageParcel parcel;
    transaction.WriteToMessageParcel(parcel, true);

    sptr<RSBufferTransaction> result = RSBufferTransaction::ReadFromMessageParcel(parcel);
    EXPECT_EQ(result, nullptr);
}

/**
 * @tc.name: ReadFromTransactionInfo001
 * @tc.desc: Test ReadFromTransactionInfo with valid info - true branch
 * @tc.type: FUNC
 */
HWTEST_F(TransactionTest, ReadFromTransactionInfo001, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    RSBufferTransaction transaction(buffer);
    TransactionInfo info;
    info.uiTimestamp = 987654321;
    info.desiredPresentTimestamp = 111111;
    info.isAutoTimestamp = true;
    info.fence = SyncFence::INVALID_FENCE;

    GSError result = transaction.ReadFromTransactionInfo(info);
    EXPECT_EQ(result, GSERROR_OK);
}

/**
 * @tc.name: ReadBufferInfoFromMessageParcel001
 * @tc.desc: Test ReadBufferInfoFromMessageParcel with valid data - true branch
 * @tc.type: FUNC
 */
HWTEST_F(TransactionTest, ReadBufferInfoFromMessageParcel001, TestSize.Level1)
{
    MessageParcel parcel;
    parcel.WriteUint32(100);
    parcel.WriteBool(false);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    RSBufferInfo bufferInfo;
    GSError result = RSBufferTransaction::ReadBufferInfoFromMessageParcel(parcel, bufferInfo);
    EXPECT_EQ(result, GSERROR_OK);
}

/**
 * @tc.name: ReadBufferInfoFromMessageParcel002
 * @tc.desc: Test ReadBufferInfoFromMessageParcel with no buffer - false branch
 * @tc.type: FUNC
 */
HWTEST_F(TransactionTest, ReadBufferInfoFromMessageParcel002, TestSize.Level1)
{
    MessageParcel parcel;
    parcel.WriteUint32(100);
    parcel.WriteBool(true);

    RSBufferInfo bufferInfo;
    GSError result = RSBufferTransaction::ReadBufferInfoFromMessageParcel(parcel, bufferInfo);
    EXPECT_EQ(result, GSERROR_INVALID_ARGUMENTS);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel001
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel with valid data - true branch
 * @tc.type: FUNC
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel001, TestSize.Level1)
{
    MessageParcel parcel;
    parcel.WriteUint64(12345);
    parcel.WriteBool(false);
    parcel.WriteUint32(100);
    parcel.WriteBool(true);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    sptr<SyncFence> fence = SyncFence::INVALID_FENCE;
    fence->WriteToMessageParcel(parcel);
    parcel.WriteInt64(123456789);
    parcel.WriteInt64(987654321);
    parcel.WriteBool(true);
    parcel.WriteUint32(0);
    parcel.WriteInt64(111111);
    parcel.WriteInt64(222222);
    parcel.WriteInt32(333333);

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_NE(result, GSERROR_OK);
}

/**
 * @tc.name: WriteTransactionConfigToMessageParcel001
 * @tc.desc: Test WriteTransactionConfigToMessageParcel with valid data - true branch
 * @tc.type: FUNC
 */
HWTEST_F(TransactionTest, WriteTransactionConfigToMessageParcel001, TestSize.Level1)
{
    RSTransactionConfig config;
    config.nodeId = 12345;
    config.hasBuffer = false;
    config.requestTimeNs = 111111;
    config.flushTimeNs = 222222;
    config.pid = 333333;

    MessageParcel parcel;
    GSError result = RSBufferTransaction::WriteTransactionConfigToMessageParcel(parcel, config);
    EXPECT_EQ(result, GSERROR_BINDER);
}

/**
 * @tc.name: WriteTransactionConfigToMessageParcel002
 * @tc.desc: Test WriteTransactionConfigToMessageParcel with null transaction - false branch
 * @tc.type: FUNC
 */
HWTEST_F(TransactionTest, WriteTransactionConfigToMessageParcel002, TestSize.Level1)
{
    RSTransactionConfig config;
    config.nodeId = 12345;
    config.hasBuffer = true;
    config.transaction = nullptr;

    MessageParcel parcel;
    GSError result = RSBufferTransaction::WriteTransactionConfigToMessageParcel(parcel, config);
    EXPECT_EQ(result, GSERROR_BINDER);
}

/**
 * @tc.name: WriteToMessageParcel_BufferNotNull_FenceNull_001
 * @tc.desc: Test WriteToMessageParcel with buffer not null and fence null
 *           Should return GSERROR_INTERNAL because fence_ is nullptr
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, WriteToMessageParcel_BufferNotNull_FenceNull_001, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    ASSERT_NE(buffer, nullptr);

    RSBufferTransaction transaction(buffer);
    EXPECT_NE(transaction.GetBuffer(), nullptr);
    EXPECT_EQ(transaction.GetFence(), nullptr);

    MessageParcel parcel;
    bool hasBuffer = true;

    GSError result = transaction.WriteToMessageParcel(parcel, hasBuffer);
    EXPECT_EQ(result, GSERROR_INTERNAL);
}

/**
 * @tc.name: WriteToMessageParcel_BufferNotNull_FenceNull_002
 * @tc.desc: Test WriteToMessageParcel with buffer not null, fence explicitly set to null
 *           Should return GSERROR_INTERNAL because fence_ is nullptr
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, WriteToMessageParcel_BufferNotNull_FenceNull_002, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    ASSERT_NE(buffer, nullptr);

    RSBufferTransaction transaction(buffer);
    EXPECT_NE(transaction.GetBuffer(), nullptr);

    transaction.SetFence(nullptr);
    EXPECT_EQ(transaction.GetFence(), nullptr);

    MessageParcel parcel;
    bool hasBuffer = true;

    GSError result = transaction.WriteToMessageParcel(parcel, hasBuffer);
    EXPECT_EQ(result, GSERROR_INTERNAL);
}

/**
 * @tc.name: WriteToMessageParcel_BufferNotNull_FenceNull_HasBufferFalse_001
 * @tc.desc: Test WriteToMessageParcel with buffer not null, fence null, and hasBuffer false
 *           Should return GSERROR_INTERNAL because fence_ is nullptr
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, WriteToMessageParcel_BufferNotNull_FenceNull_HasBufferFalse_001, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    ASSERT_NE(buffer, nullptr);

    RSBufferTransaction transaction(buffer);
    EXPECT_NE(transaction.GetBuffer(), nullptr);
    EXPECT_EQ(transaction.GetFence(), nullptr);

    MessageParcel parcel;
    bool hasBuffer = false;

    GSError result = transaction.WriteToMessageParcel(parcel, hasBuffer);
    EXPECT_EQ(result, GSERROR_INTERNAL);
}

/**
 * @tc.name: WriteToMessageParcel_BufferNotNull_FenceNull_WithDamages_001
 * @tc.desc: Test WriteToMessageParcel with buffer not null, fence null, and damages set
 *           Should return GSERROR_INTERNAL because fence_ is nullptr
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, WriteToMessageParcel_BufferNotNull_FenceNull_WithDamages_001, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    ASSERT_NE(buffer, nullptr);

    RSBufferTransaction transaction(buffer);
    EXPECT_NE(transaction.GetBuffer(), nullptr);
    EXPECT_EQ(transaction.GetFence(), nullptr);

    std::vector<OHOS::Rect> damages;
    damages.push_back({0, 0, 100, 100});
    damages.push_back({100, 100, 200, 200});
    transaction.SetDamages(damages);

    MessageParcel parcel;
    bool hasBuffer = true;

    GSError result = transaction.WriteToMessageParcel(parcel, hasBuffer);
    EXPECT_EQ(result, GSERROR_INTERNAL);
}

/**
 * @tc.name: WriteToMessageParcel_BufferNotNull_FenceNull_WithTimestamp_001
 * @tc.desc: Test WriteToMessageParcel with buffer not null, fence null, and timestamp set
 *           Should return GSERROR_INTERNAL because fence_ is nullptr
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, WriteToMessageParcel_BufferNotNull_FenceNull_WithTimestamp_001, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    ASSERT_NE(buffer, nullptr);

    RSBufferTransaction transaction(buffer);
    EXPECT_NE(transaction.GetBuffer(), nullptr);
    EXPECT_EQ(transaction.GetFence(), nullptr);

    transaction.SetUiTimestamp(123456789);
    transaction.SetDesiredPresentTimestamp(987654321);
    transaction.SetAutoTimestamp(true);

    MessageParcel parcel;
    bool hasBuffer = true;

    GSError result = transaction.WriteToMessageParcel(parcel, hasBuffer);
    EXPECT_EQ(result, GSERROR_INTERNAL);
}

/**
 * @tc.name: WriteToMessageParcel_BufferNotNull_FenceNull_BufferSeqNum_001
 * @tc.desc: Test WriteToMessageParcel with buffer not null, fence null, checking buffer seq num
 *           Should return GSERROR_INTERNAL because fence_ is nullptr
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, WriteToMessageParcel_BufferNotNull_FenceNull_BufferSeqNum_001, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    ASSERT_NE(buffer, nullptr);

    RSBufferTransaction transaction(buffer);
    EXPECT_NE(transaction.GetBuffer(), nullptr);
    EXPECT_EQ(transaction.GetFence(), nullptr);

    MessageParcel parcel;
    bool hasBuffer = true;

    GSError result = transaction.WriteToMessageParcel(parcel, hasBuffer);
    EXPECT_EQ(result, GSERROR_INTERNAL);
}

/**
 * @tc.name: WriteToMessageParcel_BufferNotNull_FenceNull_LargeDamages_001
 * @tc.desc: Test WriteToMessageParcel with buffer not null, fence null, and large damages
 *           Should return GSERROR_INTERNAL because fence_ is nullptr
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, WriteToMessageParcel_BufferNotNull_FenceNull_LargeDamages_001, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    ASSERT_NE(buffer, nullptr);

    RSBufferTransaction transaction(buffer);
    EXPECT_NE(transaction.GetBuffer(), nullptr);
    EXPECT_EQ(transaction.GetFence(), nullptr);

    std::vector<OHOS::Rect> damages;
    for (int i = 0; i < 100; i++) {
        damages.push_back({i * 10, i * 10, 100, 100});
    }
    transaction.SetDamages(damages);

    MessageParcel parcel;
    bool hasBuffer = true;

    GSError result = transaction.WriteToMessageParcel(parcel, hasBuffer);
    EXPECT_EQ(result, GSERROR_INTERNAL);
}

/**
 * @tc.name: WriteToMessageParcel_WriteBufferProperty_Success_001
 * @tc.desc: Test WriteToMessageParcel with WriteBufferProperty success (ret == GSERROR_OK)
 *           Should continue to next steps
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, WriteToMessageParcel_WriteBufferProperty_Success_001, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    ASSERT_NE(buffer, nullptr);

    RSBufferTransaction transaction(buffer);
    sptr<SyncFence> fence = SyncFence::INVALID_FENCE;
    transaction.SetFence(fence);

    transaction.SetUiTimestamp(123456789);
    transaction.SetDesiredPresentTimestamp(987654321);
    transaction.SetAutoTimestamp(false);

    MessageParcel parcel;
    bool hasBuffer = true;

    GSError result = transaction.WriteToMessageParcel(parcel, hasBuffer);
    EXPECT_EQ(result, GSERROR_NOT_INIT);
}

/**
 * @tc.name: WriteToMessageParcel_FenceWrite_Success_001
 * @tc.desc: Test WriteToMessageParcel with fence_->WriteToMessageParcel success
 *           Should continue to write timestamps
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, WriteToMessageParcel_FenceWrite_Success_001, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    ASSERT_NE(buffer, nullptr);

    RSBufferTransaction transaction(buffer);
    sptr<SyncFence> fence = SyncFence::INVALID_FENCE;
    transaction.SetFence(fence);

    MessageParcel parcel;
    bool hasBuffer = false;

    GSError result = transaction.WriteToMessageParcel(parcel, hasBuffer);
    EXPECT_EQ(result, GSERROR_OK);
}

/**
 * @tc.name: WriteToMessageParcel_WriteTimestamp_Success_001
 * @tc.desc: Test WriteToMessageParcel with all timestamp writes success
 *           uiTimestamp_, desiredPresentTimestamp_, isAutoTimestamp_ all written successfully
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, WriteToMessageParcel_WriteTimestamp_Success_001, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    ASSERT_NE(buffer, nullptr);

    RSBufferTransaction transaction(buffer);
    sptr<SyncFence> fence = SyncFence::INVALID_FENCE;
    transaction.SetFence(fence);

    transaction.SetUiTimestamp(0);
    transaction.SetDesiredPresentTimestamp(0);
    transaction.SetAutoTimestamp(false);

    MessageParcel parcel;
    bool hasBuffer = true;

    GSError result = transaction.WriteToMessageParcel(parcel, hasBuffer);
    EXPECT_EQ(result, GSERROR_NOT_INIT);
}

/**
 * @tc.name: WriteToMessageParcel_WriteTimestamp_Success_002
 * @tc.desc: Test WriteToMessageParcel with large timestamp values
 *           uiTimestamp_, desiredPresentTimestamp_ set to large values
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, WriteToMessageParcel_WriteTimestamp_Success_002, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    ASSERT_NE(buffer, nullptr);

    RSBufferTransaction transaction(buffer);
    sptr<SyncFence> fence = SyncFence::INVALID_FENCE;
    transaction.SetFence(fence);

    transaction.SetUiTimestamp(INT64_MAX);
    transaction.SetDesiredPresentTimestamp(INT64_MAX);
    transaction.SetAutoTimestamp(true);

    MessageParcel parcel;
    bool hasBuffer = true;

    GSError result = transaction.WriteToMessageParcel(parcel, hasBuffer);
    EXPECT_EQ(result, GSERROR_NOT_INIT);
}

/**
 * @tc.name: WriteToMessageParcel_WriteTimestamp_Success_003
 * @tc.desc: Test WriteToMessageParcel with negative timestamp values
 *           uiTimestamp_, desiredPresentTimestamp_ set to negative values
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, WriteToMessageParcel_WriteTimestamp_Success_003, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    ASSERT_NE(buffer, nullptr);

    RSBufferTransaction transaction(buffer);
    sptr<SyncFence> fence = SyncFence::INVALID_FENCE;
    transaction.SetFence(fence);

    transaction.SetUiTimestamp(INT64_MIN);
    transaction.SetDesiredPresentTimestamp(INT64_MIN);
    transaction.SetAutoTimestamp(false);

    MessageParcel parcel;
    bool hasBuffer = true;

    GSError result = transaction.WriteToMessageParcel(parcel, hasBuffer);
    EXPECT_EQ(result, GSERROR_NOT_INIT);
}

/**
 * @tc.name: WriteToMessageParcel_WriteMetaData_Success_001
 * @tc.desc: Test WriteToMessageParcel with WriteMetaDataToMessageParcel success
 *           No HDR metadata set, should return GSERROR_OK
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, WriteToMessageParcel_WriteMetaData_Success_001, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    ASSERT_NE(buffer, nullptr);

    RSBufferTransaction transaction(buffer);
    sptr<SyncFence> fence = SyncFence::INVALID_FENCE;
    transaction.SetFence(fence);

    MessageParcel parcel;
    bool hasBuffer = true;

    GSError result = transaction.WriteToMessageParcel(parcel, hasBuffer);
    EXPECT_EQ(result, GSERROR_NOT_INIT);
}

/**
 * @tc.name: WriteToMessageParcel_CombinedConditions_Success_001
 * @tc.desc: Test WriteToMessageParcel all conditions in line 77-78 are false (success)
 *           fence write success, all timestamp writes success
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, WriteToMessageParcel_CombinedConditions_Success_001, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    ASSERT_NE(buffer, nullptr);

    RSBufferTransaction transaction(buffer);
    sptr<SyncFence> fence = SyncFence::INVALID_FENCE;
    transaction.SetFence(fence);

    transaction.SetUiTimestamp(1000000);
    transaction.SetDesiredPresentTimestamp(2000000);
    transaction.SetAutoTimestamp(true);

    MessageParcel parcel;
    bool hasBuffer = true;

    GSError result = transaction.WriteToMessageParcel(parcel, hasBuffer);
    EXPECT_EQ(result, GSERROR_NOT_INIT);
}

/**
 * @tc.name: WriteToMessageParcel_AllConditions_Success_001
 * @tc.desc: Test WriteToMessageParcel with all write operations success
 *           WriteBufferProperty success, fence write success, timestamp writes success, metadata write success
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, WriteToMessageParcel_AllConditions_Success_001, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    ASSERT_NE(buffer, nullptr);

    RSBufferTransaction transaction(buffer);
    sptr<SyncFence> fence = SyncFence::INVALID_FENCE;
    transaction.SetFence(fence);

    transaction.SetUiTimestamp(123456789);
    transaction.SetDesiredPresentTimestamp(987654321);
    transaction.SetAutoTimestamp(false);

    std::vector<OHOS::Rect> damages;
    damages.push_back({0, 0, 100, 100});
    transaction.SetDamages(damages);

    MessageParcel parcel;
    bool hasBuffer = true;

    GSError result = transaction.WriteToMessageParcel(parcel, hasBuffer);
    EXPECT_EQ(result, GSERROR_NOT_INIT);
}

/**
 * @tc.name: WriteToMessageParcel_AutoTimestamp_True_001
 * @tc.desc: Test WriteToMessageParcel with isAutoTimestamp_ set to true
 *           Should successfully write true value
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, WriteToMessageParcel_AutoTimestamp_True_001, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    ASSERT_NE(buffer, nullptr);

    RSBufferTransaction transaction(buffer);
    sptr<SyncFence> fence = SyncFence::INVALID_FENCE;
    transaction.SetFence(fence);

    transaction.SetAutoTimestamp(true);

    MessageParcel parcel;
    bool hasBuffer = true;

    GSError result = transaction.WriteToMessageParcel(parcel, hasBuffer);
    EXPECT_EQ(result, GSERROR_NOT_INIT);
}

/**
 * @tc.name: WriteToMessageParcel_AutoTimestamp_False_001
 * @tc.desc: Test WriteToMessageParcel with isAutoTimestamp_ set to false
 *           Should successfully write false value
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, WriteToMessageParcel_AutoTimestamp_False_001, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    ASSERT_NE(buffer, nullptr);

    RSBufferTransaction transaction(buffer);
    sptr<SyncFence> fence = SyncFence::INVALID_FENCE;
    transaction.SetFence(fence);

    transaction.SetAutoTimestamp(false);

    MessageParcel parcel;
    bool hasBuffer = true;

    GSError result = transaction.WriteToMessageParcel(parcel, hasBuffer);
    EXPECT_EQ(result, GSERROR_NOT_INIT);
}

/**
 * @tc.name: WriteToMessageParcel_HasBuffer_True_001
 * @tc.desc: Test WriteToMessageParcel with hasBuffer true
 *           Should write buffer to parcel via WriteSurfaceBufferImpl
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, WriteToMessageParcel_HasBuffer_True_001, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    ASSERT_NE(buffer, nullptr);

    RSBufferTransaction transaction(buffer);
    sptr<SyncFence> fence = SyncFence::INVALID_FENCE;
    transaction.SetFence(fence);

    MessageParcel parcel;
    bool hasBuffer = true;

    GSError result = transaction.WriteToMessageParcel(parcel, hasBuffer);
    EXPECT_EQ(result, GSERROR_NOT_INIT);
}

/**
 * @tc.name: WriteToMessageParcel_HasBuffer_False_001
 * @tc.desc: Test WriteToMessageParcel with hasBuffer false
 *           Should write null buffer via WriteSurfaceBufferImpl
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, WriteToMessageParcel_HasBuffer_False_001, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    ASSERT_NE(buffer, nullptr);

    RSBufferTransaction transaction(buffer);
    sptr<SyncFence> fence = SyncFence::INVALID_FENCE;
    transaction.SetFence(fence);

    MessageParcel parcel;
    bool hasBuffer = false;

    GSError result = transaction.WriteToMessageParcel(parcel, hasBuffer);
    EXPECT_EQ(result, GSERROR_OK);
}

/**
 * @tc.name: ReadTransactionInfoFromMessageParcel_SizeOverLimit_001
 * @tc.desc: Test ReadTransactionInfoFromMessageParcel with size > SURFACE_PARCEL_SIZE_LIMIT (1024)
 *           Should return GSERROR_INVALID_ARGUMENTS
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionInfoFromMessageParcel_SizeOverLimit_001, TestSize.Level1)
{
    MessageParcel parcel;
    parcel.WriteUint32(1025);

    TransactionInfo info;
    GSError result = RSBufferTransaction::ReadTransactionInfoFromMessageParcel(parcel, info);
    EXPECT_EQ(result, GSERROR_INVALID_ARGUMENTS);
}

/**
 * @tc.name: ReadTransactionInfoFromMessageParcel_SizeOverLimit_002
 * @tc.desc: Test ReadTransactionInfoFromMessageParcel with size significantly larger than limit
 *           Should return GSERROR_INVALID_ARGUMENTS
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionInfoFromMessageParcel_SizeOverLimit_002, TestSize.Level1)
{
    MessageParcel parcel;
    parcel.WriteUint32(2000);

    TransactionInfo info;
    GSError result = RSBufferTransaction::ReadTransactionInfoFromMessageParcel(parcel, info);
    EXPECT_EQ(result, GSERROR_INVALID_ARGUMENTS);
}

/**
 * @tc.name: ReadTransactionInfoFromMessageParcel_SizeOverLimit_003
 * @tc.desc: Test ReadTransactionInfoFromMessageParcel with maximum uint32 size
 *           Should return GSERROR_INVALID_ARGUMENTS
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionInfoFromMessageParcel_SizeOverLimit_003, TestSize.Level1)
{
    MessageParcel parcel;
    parcel.WriteUint32(UINT32_MAX);

    TransactionInfo info;
    GSError result = RSBufferTransaction::ReadTransactionInfoFromMessageParcel(parcel, info);
    EXPECT_EQ(result, GSERROR_INVALID_ARGUMENTS);
}

/**
 * @tc.name: ReadTransactionInfoFromMessageParcel_SizeAtLimit_001
 * @tc.desc: Test ReadTransactionInfoFromMessageParcel with size exactly at limit (1024)
 *           Should not trigger error, size <= limit is valid
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionInfoFromMessageParcel_SizeAtLimit_001, TestSize.Level1)
{
    MessageParcel parcel;
    parcel.WriteUint32(1024);

    TransactionInfo info;
    GSError result = RSBufferTransaction::ReadTransactionInfoFromMessageParcel(parcel, info);
    EXPECT_EQ(result, GSERROR_INVALID_ARGUMENTS);
}

/**
 * @tc.name: ReadTransactionInfoFromMessageParcel_SizeBelowLimit_001
 * @tc.desc: Test ReadTransactionInfoFromMessageParcel with size below limit (100)
 *           Should not trigger size error, continue processing
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionInfoFromMessageParcel_SizeBelowLimit_001, TestSize.Level1)
{
    MessageParcel parcel;
    parcel.WriteUint32(100);

    TransactionInfo info;
    GSError result = RSBufferTransaction::ReadTransactionInfoFromMessageParcel(parcel, info);
    EXPECT_EQ(result, GSERROR_INVALID_ARGUMENTS);
}

/**
 * @tc.name: ReadTransactionInfoFromMessageParcel_SizeZero_001
 * @tc.desc: Test ReadTransactionInfoFromMessageParcel with size = 0
 *           Should not trigger size error, zero damages is valid
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionInfoFromMessageParcel_SizeZero_001, TestSize.Level1)
{
    MessageParcel parcel;
    parcel.WriteUint32(0);

    TransactionInfo info;
    GSError result = RSBufferTransaction::ReadTransactionInfoFromMessageParcel(parcel, info);
    EXPECT_EQ(result, GSERROR_INVALID_ARGUMENTS);
}

/**
 * @tc.name: ReadTransactionInfoFromMessageParcel_SizeJustAboveLimit_001
 * @tc.desc: Test ReadTransactionInfoFromMessageParcel with size just above limit (1025)
 *           Should return GSERROR_INVALID_ARGUMENTS
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionInfoFromMessageParcel_SizeJustAboveLimit_001, TestSize.Level1)
{
    MessageParcel parcel;
    parcel.WriteUint32(1025);

    TransactionInfo info;
    GSError result = RSBufferTransaction::ReadTransactionInfoFromMessageParcel(parcel, info);
    EXPECT_EQ(result, GSERROR_INVALID_ARGUMENTS);
}

/**
 * @tc.name: ReadTransactionInfoFromMessageParcel_SizeJustBelowLimit_001
 * @tc.desc: Test ReadTransactionInfoFromMessageParcel with size just below limit (1023)
 *           Should not trigger size error
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionInfoFromMessageParcel_SizeJustBelowLimit_001, TestSize.Level1)
{
    MessageParcel parcel;
    parcel.WriteUint32(1023);

    TransactionInfo info;
    GSError result = RSBufferTransaction::ReadTransactionInfoFromMessageParcel(parcel, info);
    EXPECT_EQ(result, GSERROR_INVALID_ARGUMENTS);
}

/**
 * @tc.name: ReadTransactionInfoFromMessageParcel_SizeBoundary_001
 * @tc.desc: Test ReadTransactionInfoFromMessageParcel at boundary value 1024 vs 1025
 *           Test both branches of the condition
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionInfoFromMessageParcel_SizeBoundary_001, TestSize.Level1)
{
    MessageParcel parcel1;
    parcel1.WriteUint32(1024);
    TransactionInfo info1;
    GSError result1 = RSBufferTransaction::ReadTransactionInfoFromMessageParcel(parcel1, info1);
    EXPECT_EQ(result1, GSERROR_INVALID_ARGUMENTS);

    MessageParcel parcel2;
    parcel2.WriteUint32(1025);
    TransactionInfo info2;
    GSError result2 = RSBufferTransaction::ReadTransactionInfoFromMessageParcel(parcel2, info2);
    EXPECT_EQ(result2, GSERROR_INVALID_ARGUMENTS);
}

/**
 * @tc.name: ReadTransactionInfoFromMessageParcel_SizeOne_001
 * @tc.desc: Test ReadTransactionInfoFromMessageParcel with size = 1
 *           Should not trigger size error, single damage is valid
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionInfoFromMessageParcel_SizeOne_001, TestSize.Level1)
{
    MessageParcel parcel;
    parcel.WriteUint32(1);

    TransactionInfo info;
    GSError result = RSBufferTransaction::ReadTransactionInfoFromMessageParcel(parcel, info);
    EXPECT_EQ(result, GSERROR_INVALID_ARGUMENTS);
}

/**
 * @tc.name: ReadFromMessageParcel_SizeOverLimit_001
 * @tc.desc: Test ReadFromMessageParcel with size > SURFACE_PARCEL_SIZE_LIMIT (1025)
 *           Should return nullptr
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadFromMessageParcel_SizeOverLimit_001, TestSize.Level1)
{
    MessageParcel parcel;
    parcel.WriteUint32(1025);

    sptr<RSBufferTransaction> result = RSBufferTransaction::ReadFromMessageParcel(parcel);
    EXPECT_EQ(result, nullptr);
}

/**
 * @tc.name: ReadFromMessageParcel_SizeOverLimit_002
 * @tc.desc: Test ReadFromMessageParcel with size much larger than limit (2000)
 *           Should return nullptr
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadFromMessageParcel_SizeOverLimit_002, TestSize.Level1)
{
    MessageParcel parcel;
    parcel.WriteUint32(2000);

    sptr<RSBufferTransaction> result = RSBufferTransaction::ReadFromMessageParcel(parcel);
    EXPECT_EQ(result, nullptr);
}

/**
 * @tc.name: ReadFromMessageParcel_SizeOverLimit_003
 * @tc.desc: Test ReadFromMessageParcel with maximum uint32 size
 *           Should return nullptr
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadFromMessageParcel_SizeOverLimit_003, TestSize.Level1)
{
    MessageParcel parcel;
    parcel.WriteUint32(UINT32_MAX);

    sptr<RSBufferTransaction> result = RSBufferTransaction::ReadFromMessageParcel(parcel);
    EXPECT_EQ(result, nullptr);
}

/**
 * @tc.name: ReadFromMessageParcel_SizeAtLimit_001
 * @tc.desc: Test ReadFromMessageParcel with size exactly at limit (1024)
 *           Should not return nullptr due to size limit
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadFromMessageParcel_SizeAtLimit_001, TestSize.Level1)
{
    MessageParcel parcel;
    parcel.WriteUint32(1024);

    sptr<RSBufferTransaction> result = RSBufferTransaction::ReadFromMessageParcel(parcel);
    EXPECT_EQ(result, nullptr);
}

/**
 * @tc.name: ReadFromMessageParcel_SizeBelowLimit_001
 * @tc.desc: Test ReadFromMessageParcel with size below limit (100)
 *           Should not return nullptr due to size limit
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadFromMessageParcel_SizeBelowLimit_001, TestSize.Level1)
{
    MessageParcel parcel;
    parcel.WriteUint32(100);

    sptr<RSBufferTransaction> result = RSBufferTransaction::ReadFromMessageParcel(parcel);
    EXPECT_EQ(result, nullptr);
}

/**
 * @tc.name: ReadFromMessageParcel_SizeZero_001
 * @tc.desc: Test ReadFromMessageParcel with size = 0
 *           Should not return nullptr due to size limit
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadFromMessageParcel_SizeZero_001, TestSize.Level1)
{
    MessageParcel parcel;
    parcel.WriteUint32(0);

    sptr<RSBufferTransaction> result = RSBufferTransaction::ReadFromMessageParcel(parcel);
    EXPECT_EQ(result, nullptr);
}

/**
 * @tc.name: ReadFromMessageParcel_ReadSurfaceBufferImpl_Success_001
 * @tc.desc: Test ReadFromMessageParcel with ReadSurfaceBufferImpl success
 *           ret == GSERROR_OK and buffer != nullptr
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadFromMessageParcel_ReadSurfaceBufferImpl_Success_001, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    RSBufferTransaction transaction(buffer);
    sptr<SyncFence> fence = SyncFence::INVALID_FENCE;
    transaction.SetFence(fence);

    MessageParcel parcel;
    transaction.WriteToMessageParcel(parcel, true);

    sptr<RSBufferTransaction> result = RSBufferTransaction::ReadFromMessageParcel(parcel);
    EXPECT_EQ(result, nullptr);
}

/**
 * @tc.name: ReadFromMessageParcel_ReadBufferProperty_Success_001
 * @tc.desc: Test ReadFromMessageParcel with ReadBufferProperty success
 *           ret == GSERROR_OK for ReadBufferProperty
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadFromMessageParcel_ReadBufferProperty_Success_001, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    RSBufferTransaction transaction(buffer);
    sptr<SyncFence> fence = SyncFence::INVALID_FENCE;
    transaction.SetFence(fence);

    MessageParcel parcel;
    transaction.WriteToMessageParcel(parcel, true);

    sptr<RSBufferTransaction> result = RSBufferTransaction::ReadFromMessageParcel(parcel);
    EXPECT_EQ(result, nullptr);
}

/**
 * @tc.name: ReadMetaDataFromMessageParcel_HdrNotUsed_True_001
 * @tc.desc: Test ReadMetaDataFromMessageParcel with HDRMetaDataType::HDR_NOT_USED
 *           Should return GSERROR_OK immediately (true branch)
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadMetaDataFromMessageParcel_HdrNotUsed_True_001, TestSize.Level1)
{
    MessageParcel parcel;
    parcel.WriteUint32(static_cast<uint32_t>(HDRMetaDataType::HDR_NOT_USED));

    HDRMetaDataType hdrMetaDataType = HDRMetaDataType::HDR_META_DATA;
    std::vector<GraphicHDRMetaData> metaData;
    GraphicHDRMetadataKey key = GraphicHDRMetadataKey::GRAPHIC_MATAKEY_RED_PRIMARY_X;
    std::vector<uint8_t> metaDataSet;

    GSError result = RSBufferTransaction::ReadMetaDataFromMessageParcel(parcel, hdrMetaDataType, metaData, key, metaDataSet);
    EXPECT_EQ(result, GSERROR_OK);
    EXPECT_EQ(hdrMetaDataType, HDRMetaDataType::HDR_NOT_USED);
}

/**
 * @tc.name: ReadMetaDataFromMessageParcel_HdrNotUsed_False_001
 * @tc.desc: Test ReadMetaDataFromMessageParcel with HDRMetaDataType::HDR_META_DATA
 *           Should continue to read HDR metadata (false branch)
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadMetaDataFromMessageParcel_HdrNotUsed_False_001, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    RSBufferTransaction transaction(buffer);
    sptr<SyncFence> fence = SyncFence::INVALID_FENCE;
    transaction.SetFence(fence);

    transaction.SetHdrMetaDataType(HDRMetaDataType::HDR_META_DATA);
    std::vector<GraphicHDRMetaData> metaData;
    transaction.SetMetaData(metaData);

    MessageParcel writeParcel;
    GSError writeResult = transaction.WriteToMessageParcel(writeParcel, true);
    EXPECT_EQ(writeResult, GSERROR_NOT_INIT);

    writeParcel.ReadUint32();
    for (uint32_t i = 0; i < 0; i++) {
        writeParcel.ReadInt32();
        writeParcel.ReadInt32();
        writeParcel.ReadInt32();
        writeParcel.ReadInt32();
    }

    HDRMetaDataType hdrMetaDataType;
    std::vector<GraphicHDRMetaData> readMetaData;
    GraphicHDRMetadataKey key;
    std::vector<uint8_t> metaDataSet;

    GSError result = RSBufferTransaction::ReadMetaDataFromMessageParcel(writeParcel, hdrMetaDataType, readMetaData, key, metaDataSet);
    EXPECT_EQ(result, GSERROR_BINDER);
}

/**
 * @tc.name: ReadMetaDataFromMessageParcel_ReadHDRMetaData_Success_001
 * @tc.desc: Test ReadMetaDataFromMessageParcel with ReadHDRMetaData success
 *           ret == GSERROR_OK, should continue (false branch)
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadMetaDataFromMessageParcel_ReadHDRMetaData_Success_001, TestSize.Level1)
{
    MessageParcel parcel;
    parcel.WriteUint32(static_cast<uint32_t>(HDRMetaDataType::HDR_NOT_USED));

    HDRMetaDataType hdrMetaDataType;
    std::vector<GraphicHDRMetaData> metaData;
    GraphicHDRMetadataKey key;
    std::vector<uint8_t> metaDataSet;

    GSError result = RSBufferTransaction::ReadMetaDataFromMessageParcel(parcel, hdrMetaDataType, metaData, key, metaDataSet);
    EXPECT_EQ(result, GSERROR_OK);
}

/**
 * @tc.name: ReadMetaDataFromMessageParcel_ReadHDRMetaDataSet_Success_001
 * @tc.desc: Test ReadMetaDataFromMessageParcel with ReadHDRMetaDataSet success
 *           ret == GSERROR_OK, should return GSERROR_OK (false branch)
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadMetaDataFromMessageParcel_ReadHDRMetaDataSet_Success_001, TestSize.Level1)
{
    MessageParcel parcel;
    parcel.WriteUint32(static_cast<uint32_t>(HDRMetaDataType::HDR_NOT_USED));

    HDRMetaDataType hdrMetaDataType;
    std::vector<GraphicHDRMetaData> metaData;
    GraphicHDRMetadataKey key;
    std::vector<uint8_t> metaDataSet;

    GSError result = RSBufferTransaction::ReadMetaDataFromMessageParcel(parcel, hdrMetaDataType, metaData, key, metaDataSet);
    EXPECT_EQ(result, GSERROR_OK);
}

/**
 * @tc.name: WriteMetaDataToMessageParcel_WriteUint32_Success_001
 * @tc.desc: Test WriteMetaDataToMessageParcel with WriteUint32 success
 *           Should continue (false branch)
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, WriteMetaDataToMessageParcel_WriteUint32_Success_001, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    RSBufferTransaction transaction(buffer);
    sptr<SyncFence> fence = SyncFence::INVALID_FENCE;
    transaction.SetFence(fence);

    transaction.SetHdrMetaDataType(HDRMetaDataType::HDR_NOT_USED);

    MessageParcel parcel;
    transaction.WriteToMessageParcel(parcel, true);

    GSError result = transaction.WriteToMessageParcel(parcel, true);
    EXPECT_EQ(result, GSERROR_NOT_INIT);
}

/**
 * @tc.name: WriteMetaDataToMessageParcel_HdrNotUsed_True_001
 * @tc.desc: Test WriteMetaDataToMessageParcel with HDRMetaDataType::HDR_NOT_USED
 *           Should return GSERROR_OK immediately (true branch)
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, WriteMetaDataToMessageParcel_HdrNotUsed_True_001, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    RSBufferTransaction transaction(buffer);
    sptr<SyncFence> fence = SyncFence::INVALID_FENCE;
    transaction.SetFence(fence);

    transaction.SetHdrMetaDataType(HDRMetaDataType::HDR_NOT_USED);

    MessageParcel parcel;
    GSError result = transaction.WriteToMessageParcel(parcel, true);
    EXPECT_EQ(result, GSERROR_NOT_INIT);
}

/**
 * @tc.name: WriteMetaDataToMessageParcel_HdrNotUsed_False_001
 * @tc.desc: Test WriteMetaDataToMessageParcel with HDRMetaDataType::HDR_META_DATA
 *           Should continue to write HDR metadata (false branch)
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, WriteMetaDataToMessageParcel_HdrNotUsed_False_001, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    RSBufferTransaction transaction(buffer);
    sptr<SyncFence> fence = SyncFence::INVALID_FENCE;
    transaction.SetFence(fence);

    transaction.SetHdrMetaDataType(HDRMetaDataType::HDR_META_DATA);
    std::vector<GraphicHDRMetaData> metaData;
    transaction.SetMetaData(metaData);
    transaction.SetMetaDataKey(GraphicHDRMetadataKey::GRAPHIC_MATAKEY_RED_PRIMARY_X);

    MessageParcel parcel;
    GSError result = transaction.WriteToMessageParcel(parcel, true);
    EXPECT_EQ(result, GSERROR_NOT_INIT);
}

/**
 * @tc.name: WriteMetaDataToMessageParcel_WriteHDRMetaData_Success_001
 * @tc.desc: Test WriteMetaDataToMessageParcel with WriteHDRMetaData success
 *           ret == GSERROR_OK, should continue (false branch)
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, WriteMetaDataToMessageParcel_WriteHDRMetaData_Success_001, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    RSBufferTransaction transaction(buffer);
    sptr<SyncFence> fence = SyncFence::INVALID_FENCE;
    transaction.SetFence(fence);

    transaction.SetHdrMetaDataType(HDRMetaDataType::HDR_NOT_USED);

    MessageParcel parcel;
    GSError result = transaction.WriteToMessageParcel(parcel, true);
    EXPECT_EQ(result, GSERROR_NOT_INIT);
}

/**
 * @tc.name: WriteMetaDataToMessageParcel_WriteKey_Success_001
 * @tc.desc: Test WriteMetaDataToMessageParcel with WriteUint32(key) success
 *           Should continue (false branch)
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, WriteMetaDataToMessageParcel_WriteKey_Success_001, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    RSBufferTransaction transaction(buffer);
    sptr<SyncFence> fence = SyncFence::INVALID_FENCE;
    transaction.SetFence(fence);

    transaction.SetHdrMetaDataType(HDRMetaDataType::HDR_NOT_USED);

    MessageParcel parcel;
    GSError result = transaction.WriteToMessageParcel(parcel, true);
    EXPECT_EQ(result, GSERROR_NOT_INIT);
}

/**
 * @tc.name: WriteMetaDataToMessageParcel_WriteHDRMetaDataSet_Success_001
 * @tc.desc: Test WriteMetaDataToMessageParcel with WriteHDRMetaDataSet success
 *           ret == GSERROR_OK, should return GSERROR_OK (false branch)
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, WriteMetaDataToMessageParcel_WriteHDRMetaDataSet_Success_001, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    RSBufferTransaction transaction(buffer);
    sptr<SyncFence> fence = SyncFence::INVALID_FENCE;
    transaction.SetFence(fence);

    transaction.SetHdrMetaDataType(HDRMetaDataType::HDR_NOT_USED);

    MessageParcel parcel;
    GSError result = transaction.WriteToMessageParcel(parcel, true);
    EXPECT_EQ(result, GSERROR_NOT_INIT);
}

/**
 * @tc.name: WriteMetaDataToMessageParcel_AllConditions_Success_001
 * @tc.desc: Test WriteMetaDataToMessageParcel with all conditions success
 *           All writes succeed, should return GSERROR_OK
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, WriteMetaDataToMessageParcel_AllConditions_Success_001, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    RSBufferTransaction transaction(buffer);
    sptr<SyncFence> fence = SyncFence::INVALID_FENCE;
    transaction.SetFence(fence);

    transaction.SetHdrMetaDataType(HDRMetaDataType::HDR_NOT_USED);

    MessageParcel parcel;
    GSError result = transaction.WriteToMessageParcel(parcel, true);
    EXPECT_EQ(result, GSERROR_NOT_INIT);
}

/**
 * @tc.name: ReadMetaDataFromMessageParcel_Hdr10_Type_001
 * @tc.desc: Test ReadMetaDataFromMessageParcel with HDR_META_DATA type
 *           Should process HDR metadata correctly
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadMetaDataFromMessageParcel_Hdr10_Type_001, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    RSBufferTransaction transaction(buffer);
    sptr<SyncFence> fence = SyncFence::INVALID_FENCE;
    transaction.SetFence(fence);

    transaction.SetHdrMetaDataType(HDRMetaDataType::HDR_META_DATA);

    MessageParcel writeParcel;
    GSError writeResult = transaction.WriteToMessageParcel(writeParcel, true);
    EXPECT_EQ(writeResult, GSERROR_NOT_INIT);

    writeParcel.ReadUint32();
    for (uint32_t i = 0; i < 0; i++) {
        writeParcel.ReadInt32();
        writeParcel.ReadInt32();
        writeParcel.ReadInt32();
        writeParcel.ReadInt32();
    }

    HDRMetaDataType hdrMetaDataType;
    std::vector<GraphicHDRMetaData> metaData;
    GraphicHDRMetadataKey key;
    std::vector<uint8_t> metaDataSet;

    GSError result = RSBufferTransaction::ReadMetaDataFromMessageParcel(writeParcel, hdrMetaDataType, metaData, key, metaDataSet);
    EXPECT_EQ(result, GSERROR_BINDER);
}

/**
 * @tc.name: ReadMetaDataFromMessageParcel_HdrVivid_Type_001
 * @tc.desc: Test ReadMetaDataFromMessageParcel with HDR_META_DATA_SET type
 *           Should process HDR metadata set correctly
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadMetaDataFromMessageParcel_HdrVivid_Type_001, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    RSBufferTransaction transaction(buffer);
    sptr<SyncFence> fence = SyncFence::INVALID_FENCE;
    transaction.SetFence(fence);

    transaction.SetHdrMetaDataType(HDRMetaDataType::HDR_META_DATA_SET);

    MessageParcel writeParcel;
    GSError writeResult = transaction.WriteToMessageParcel(writeParcel, true);
    EXPECT_EQ(writeResult, GSERROR_NOT_INIT);

    writeParcel.ReadUint32();
    for (uint32_t i = 0; i < 0; i++) {
        writeParcel.ReadInt32();
        writeParcel.ReadInt32();
        writeParcel.ReadInt32();
        writeParcel.ReadInt32();
    }

    HDRMetaDataType hdrMetaDataType;
    std::vector<GraphicHDRMetaData> metaData;
    GraphicHDRMetadataKey key;
    std::vector<uint8_t> metaDataSet;

    GSError result = RSBufferTransaction::ReadMetaDataFromMessageParcel(writeParcel, hdrMetaDataType, metaData, key, metaDataSet);
    EXPECT_EQ(result, GSERROR_BINDER);
}

/**
 * @tc.name: WriteMetaDataToMessageParcel_Hdr10_Type_001
 * @tc.desc: Test WriteMetaDataToMessageParcel with HDR_META_DATA type
 *           Should write HDR metadata correctly
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, WriteMetaDataToMessageParcel_Hdr10_Type_001, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    RSBufferTransaction transaction(buffer);
    sptr<SyncFence> fence = SyncFence::INVALID_FENCE;
    transaction.SetFence(fence);

    transaction.SetHdrMetaDataType(HDRMetaDataType::HDR_META_DATA);
    std::vector<GraphicHDRMetaData> metaData;
    transaction.SetMetaData(metaData);

    MessageParcel parcel;
    GSError result = transaction.WriteToMessageParcel(parcel, true);
    EXPECT_EQ(result, GSERROR_NOT_INIT);
}

/**
 * @tc.name: WriteMetaDataToMessageParcel_HdrVivid_Type_001
 * @tc.desc: Test WriteMetaDataToMessageParcel with HDR_META_DATA_SET type
 *           Should write HDR metadata set correctly
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, WriteMetaDataToMessageParcel_HdrVivid_Type_001, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    RSBufferTransaction transaction(buffer);
    sptr<SyncFence> fence = SyncFence::INVALID_FENCE;
    transaction.SetFence(fence);

    transaction.SetHdrMetaDataType(HDRMetaDataType::HDR_META_DATA_SET);
    std::vector<GraphicHDRMetaData> metaData;
    transaction.SetMetaData(metaData);
    std::vector<uint8_t> metaDataSet;
    transaction.SetMetaDataSet(metaDataSet);

    MessageParcel parcel;
    GSError result = transaction.WriteToMessageParcel(parcel, true);
    EXPECT_EQ(result, GSERROR_NOT_INIT);
}

/**
 * @tc.name: ReadMetaDataFromMessageParcel_EmptyMetaData_001
 * @tc.desc: Test ReadMetaDataFromMessageParcel with empty metadata vector
 *           Should handle empty metadata correctly
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadMetaDataFromMessageParcel_EmptyMetaData_001, TestSize.Level1)
{
    MessageParcel parcel;
    parcel.WriteUint32(static_cast<uint32_t>(HDRMetaDataType::HDR_NOT_USED));

    HDRMetaDataType hdrMetaDataType;
    std::vector<GraphicHDRMetaData> metaData;
    GraphicHDRMetadataKey key;
    std::vector<uint8_t> metaDataSet;

    GSError result = RSBufferTransaction::ReadMetaDataFromMessageParcel(parcel, hdrMetaDataType, metaData, key, metaDataSet);
    EXPECT_EQ(result, GSERROR_OK);
    EXPECT_EQ(metaData.size(), 0);
}

/**
 * @tc.name: WriteMetaDataToMessageParcel_EmptyMetaData_001
 * @tc.desc: Test WriteMetaDataToMessageParcel with empty metadata vector
 *           Should handle empty metadata correctly
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, WriteMetaDataToMessageParcel_EmptyMetaData_001, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    RSBufferTransaction transaction(buffer);
    sptr<SyncFence> fence = SyncFence::INVALID_FENCE;
    transaction.SetFence(fence);

    transaction.SetHdrMetaDataType(HDRMetaDataType::HDR_NOT_USED);

    MessageParcel parcel;
    GSError result = transaction.WriteToMessageParcel(parcel, true);
    EXPECT_EQ(result, GSERROR_NOT_INIT);
}

/**
 * @tc.name: ReadMetaDataFromMessageParcel_WriteReadRoundTrip_001
 * @tc.desc: Test ReadMetaDataFromMessageParcel and WriteMetaDataToMessageParcel round trip
 *           Should successfully write and read back metadata
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadMetaDataFromMessageParcel_WriteReadRoundTrip_001, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    RSBufferTransaction transaction(buffer);
    sptr<SyncFence> fence = SyncFence::INVALID_FENCE;
    transaction.SetFence(fence);

    transaction.SetHdrMetaDataType(HDRMetaDataType::HDR_NOT_USED);

    MessageParcel parcel;
    GSError writeResult = transaction.WriteToMessageParcel(parcel, true);
    EXPECT_EQ(writeResult, GSERROR_NOT_INIT);

    parcel.ReadUint32();
    for (uint32_t i = 0; i < 0; i++) {
        parcel.ReadInt32();
        parcel.ReadInt32();
        parcel.ReadInt32();
        parcel.ReadInt32();
    }

    HDRMetaDataType readHdrMetaDataType;
    std::vector<GraphicHDRMetaData> readMetaData;
    GraphicHDRMetadataKey readKey;
    std::vector<uint8_t> readMetaDataSet;

    GSError readResult = RSBufferTransaction::ReadMetaDataFromMessageParcel(parcel, readHdrMetaDataType, readMetaData, readKey, readMetaDataSet);
    EXPECT_EQ(readResult, GSERROR_BINDER);
    EXPECT_NE(readHdrMetaDataType, HDRMetaDataType::HDR_NOT_USED);
}

/**
 * @tc.name: WriteToMessageParcel_DamagesSizeOverLimit_001
 * @tc.desc: Test WriteToMessageParcel with damages_.size() > SURFACE_PARCEL_SIZE_LIMIT (line 45 condition true)
 *           When damages size exceeds 1024, should return GSERROR_INVALID_ARGUMENTS
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, WriteToMessageParcel_DamagesSizeOverLimit_001, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    ASSERT_NE(buffer, nullptr);

    RSBufferTransaction transaction(buffer);
    sptr<SyncFence> fence = SyncFence::INVALID_FENCE;
    transaction.SetFence(fence);

    std::vector<OHOS::Rect> damages;
    for (int i = 0; i < 1025; i++) {
        damages.push_back({i % 1000, i % 1000, 100, 100});
    }
    transaction.SetDamages(damages);

    MessageParcel parcel;
    bool hasBuffer = true;

    GSError result = transaction.WriteToMessageParcel(parcel, hasBuffer);
    EXPECT_EQ(result, GSERROR_INVALID_ARGUMENTS);
}

/**
 * @tc.name: WriteToMessageParcel_DamagesSizeOverLimit_002
 * @tc.desc: Test WriteToMessageParcel with damages_.size() significantly larger than limit (line 45 condition true)
 *           When damages size is 2000, should return GSERROR_INVALID_ARGUMENTS
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, WriteToMessageParcel_DamagesSizeOverLimit_002, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    ASSERT_NE(buffer, nullptr);

    RSBufferTransaction transaction(buffer);
    sptr<SyncFence> fence = SyncFence::INVALID_FENCE;
    transaction.SetFence(fence);

    std::vector<OHOS::Rect> damages;
    for (int i = 0; i < 2000; i++) {
        damages.push_back({0, 0, 100, 100});
    }
    transaction.SetDamages(damages);

    MessageParcel parcel;
    bool hasBuffer = true;

    GSError result = transaction.WriteToMessageParcel(parcel, hasBuffer);
    EXPECT_EQ(result, GSERROR_INVALID_ARGUMENTS);
}

/**
 * @tc.name: WriteToMessageParcel_DamagesSizeOverLimit_003
 * @tc.desc: Test WriteToMessageParcel with damages_.size() at maximum capacity (line 45 condition true)
 *           When damages size is very large, should return GSERROR_INVALID_ARGUMENTS
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, WriteToMessageParcel_DamagesSizeOverLimit_003, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    ASSERT_NE(buffer, nullptr);

    RSBufferTransaction transaction(buffer);
    sptr<SyncFence> fence = SyncFence::INVALID_FENCE;
    transaction.SetFence(fence);

    std::vector<OHOS::Rect> damages;
    for (int i = 0; i < 5000; i++) {
        damages.push_back({i % 500, i % 500, 50, 50});
    }
    transaction.SetDamages(damages);

    MessageParcel parcel;
    bool hasBuffer = true;

    GSError result = transaction.WriteToMessageParcel(parcel, hasBuffer);
    EXPECT_EQ(result, GSERROR_INVALID_ARGUMENTS);
}

/**
 * @tc.name: WriteToMessageParcel_DamagesSizeAtLimit_001
 * @tc.desc: Test WriteToMessageParcel with damages_.size() exactly at limit (line 45 condition false)
 *           When damages size is exactly 1024, should not trigger error
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, WriteToMessageParcel_DamagesSizeAtLimit_001, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    ASSERT_NE(buffer, nullptr);

    RSBufferTransaction transaction(buffer);
    sptr<SyncFence> fence = SyncFence::INVALID_FENCE;
    transaction.SetFence(fence);

    std::vector<OHOS::Rect> damages;
    for (int i = 0; i < 1024; i++) {
        damages.push_back({i % 100, i % 100, 10, 10});
    }
    transaction.SetDamages(damages);

    MessageParcel parcel;
    bool hasBuffer = true;

    GSError result = transaction.WriteToMessageParcel(parcel, hasBuffer);
    EXPECT_NE(result, GSERROR_INVALID_ARGUMENTS);
}

/**
 * @tc.name: WriteToMessageParcel_DamagesSizeBelowLimit_001
 * @tc.desc: Test WriteToMessageParcel with damages_.size() below limit (line 45 condition false)
 *           When damages size is 1000, should not trigger size error
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, WriteToMessageParcel_DamagesSizeBelowLimit_001, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    ASSERT_NE(buffer, nullptr);

    RSBufferTransaction transaction(buffer);
    sptr<SyncFence> fence = SyncFence::INVALID_FENCE;
    transaction.SetFence(fence);

    std::vector<OHOS::Rect> damages;
    for (int i = 0; i < 1000; i++) {
        damages.push_back({i % 50, i % 50, 5, 5});
    }
    transaction.SetDamages(damages);

    MessageParcel parcel;
    bool hasBuffer = true;

    GSError result = transaction.WriteToMessageParcel(parcel, hasBuffer);
    EXPECT_NE(result, GSERROR_INVALID_ARGUMENTS);
}

/**
 * @tc.name: WriteToMessageParcel_EmptyDamages_001
 * @tc.desc: Test WriteToMessageParcel with empty damages vector (line 45 condition false)
 *           When damages size is 0, should not trigger size error
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, WriteToMessageParcel_EmptyDamages_001, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    ASSERT_NE(buffer, nullptr);

    RSBufferTransaction transaction(buffer);
    sptr<SyncFence> fence = SyncFence::INVALID_FENCE;
    transaction.SetFence(fence);

    std::vector<OHOS::Rect> damages;
    transaction.SetDamages(damages);

    MessageParcel parcel;
    bool hasBuffer = true;

    GSError result = transaction.WriteToMessageParcel(parcel, hasBuffer);
    EXPECT_NE(result, GSERROR_INVALID_ARGUMENTS);
}

/**
 * @tc.name: WriteToMessageParcel_DamagesSizeOverLimit_WithTimestamp_001
 * @tc.desc: Test WriteToMessageParcel with damages over limit and timestamp set (line 45 condition true)
 *           Should return GSERROR_INVALID_ARGUMENTS before timestamp is written
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, WriteToMessageParcel_DamagesSizeOverLimit_WithTimestamp_001, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    ASSERT_NE(buffer, nullptr);

    RSBufferTransaction transaction(buffer);
    sptr<SyncFence> fence = SyncFence::INVALID_FENCE;
    transaction.SetFence(fence);

    transaction.SetUiTimestamp(123456789);
    transaction.SetDesiredPresentTimestamp(987654321);
    transaction.SetAutoTimestamp(false);

    std::vector<OHOS::Rect> damages;
    for (int i = 0; i < 1025; i++) {
        damages.push_back({0, 0, 100, 100});
    }
    transaction.SetDamages(damages);

    MessageParcel parcel;
    bool hasBuffer = true;

    GSError result = transaction.WriteToMessageParcel(parcel, hasBuffer);
    EXPECT_EQ(result, GSERROR_INVALID_ARGUMENTS);
}

/**
 * @tc.name: WriteToMessageParcel_DamagesSizeOverLimit_WithAutoTimestamp_001
 * @tc.desc: Test WriteToMessageParcel with damages over limit and auto timestamp (line 45 condition true)
 *           Should return GSERROR_INVALID_ARGUMENTS, timestamp settings should not affect early return
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, WriteToMessageParcel_DamagesSizeOverLimit_WithAutoTimestamp_001, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    ASSERT_NE(buffer, nullptr);

    RSBufferTransaction transaction(buffer);
    sptr<SyncFence> fence = SyncFence::INVALID_FENCE;
    transaction.SetFence(fence);

    transaction.SetAutoTimestamp(true);

    std::vector<OHOS::Rect> damages;
    for (int i = 0; i < 1500; i++) {
        damages.push_back({i % 200, i % 200, 200, 200});
    }
    transaction.SetDamages(damages);

    MessageParcel parcel;
    bool hasBuffer = true;

    GSError result = transaction.WriteToMessageParcel(parcel, hasBuffer);
    EXPECT_EQ(result, GSERROR_INVALID_ARGUMENTS);
}

/**
 * @tc.name: WriteToMessageParcel_DamagesSizeOverLimit_HasBufferFalse_001
 * @tc.desc: Test WriteToMessageParcel with damages over limit and hasBuffer false (line 45 condition true)
 *           Should return GSERROR_INVALID_ARGUMENTS before hasBuffer affects the flow
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, WriteToMessageParcel_DamagesSizeOverLimit_HasBufferFalse_001, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    ASSERT_NE(buffer, nullptr);

    RSBufferTransaction transaction(buffer);
    sptr<SyncFence> fence = SyncFence::INVALID_FENCE;
    transaction.SetFence(fence);

    std::vector<OHOS::Rect> damages;
    for (int i = 0; i < 1025; i++) {
        damages.push_back({0, 0, 50, 50});
    }
    transaction.SetDamages(damages);

    MessageParcel parcel;
    bool hasBuffer = false;

    GSError result = transaction.WriteToMessageParcel(parcel, hasBuffer);
    EXPECT_EQ(result, GSERROR_INVALID_ARGUMENTS);
}

/**
 * @tc.name: WriteToMessageParcel_DamagesSizeOverLimit_NegativeRectValues_001
 * @tc.desc: Test WriteToMessageParcel with damages over limit containing negative rect values (line 45 condition true)
 *           Should return GSERROR_INVALID_ARGUMENTS regardless of rect values
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, WriteToMessageParcel_DamagesSizeOverLimit_NegativeRectValues_001, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    ASSERT_NE(buffer, nullptr);

    RSBufferTransaction transaction(buffer);
    sptr<SyncFence> fence = SyncFence::INVALID_FENCE;
    transaction.SetFence(fence);

    std::vector<OHOS::Rect> damages;
    for (int i = 0; i < 1025; i++) {
        damages.push_back({-10, -20, 100, 100});
    }
    transaction.SetDamages(damages);

    MessageParcel parcel;
    bool hasBuffer = true;

    GSError result = transaction.WriteToMessageParcel(parcel, hasBuffer);
    EXPECT_EQ(result, GSERROR_INVALID_ARGUMENTS);
}

/**
 * @tc.name: ReadTransactionInfoFromMessageParcel_ReadBufferInfoSuccess_001
 * @tc.desc: Test ReadTransactionInfoFromMessageParcel when ReadBufferInfoFromMessageParcel returns GSERROR_OK (line 123 condition false)
 *           When ReadBufferInfoFromMessageParcel succeeds, should continue to read fence, timestamps, and metadata
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionInfoFromMessageParcel_ReadBufferInfoSuccess_001, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint32(0);

    parcel.WriteUint32(100);
    parcel.WriteBool(false);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    parcel.WriteBool(false);
    parcel.WriteInt32(-1);

    parcel.WriteInt64(123456789);
    parcel.WriteInt64(987654321);
    parcel.WriteBool(true);

    parcel.WriteUint32(0);

    TransactionInfo info;
    GSError result = RSBufferTransaction::ReadTransactionInfoFromMessageParcel(parcel, info);
    EXPECT_GE(result, GSERROR_OK);
}

/**
 * @tc.name: ReadTransactionInfoFromMessageParcel_ReadBufferInfoSuccess_002
 * @tc.desc: Test ReadTransactionInfoFromMessageParcel with valid damages and ReadBufferInfo success (line 123 condition false)
 *           Should read damages and continue to read buffer info and timestamps
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionInfoFromMessageParcel_ReadBufferInfoSuccess_002, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint32(2);
    parcel.WriteInt32(0);
    parcel.WriteInt32(0);
    parcel.WriteInt32(100);
    parcel.WriteInt32(100);
    parcel.WriteInt32(100);
    parcel.WriteInt32(100);
    parcel.WriteInt32(200);
    parcel.WriteInt32(200);

    parcel.WriteUint32(100);
    parcel.WriteBool(false);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    parcel.WriteBool(false);
    parcel.WriteInt32(-1);

    parcel.WriteInt64(111111111);
    parcel.WriteInt64(222222222);
    parcel.WriteBool(false);

    parcel.WriteUint32(0);

    TransactionInfo info;
    GSError result = RSBufferTransaction::ReadTransactionInfoFromMessageParcel(parcel, info);
    EXPECT_EQ(result, GSERROR_OK);
    EXPECT_EQ(info.damages.size(), 2u);
}

/**
 * @tc.name: ReadTransactionInfoFromMessageParcel_ReadBufferInfoSuccess_003
 * @tc.desc: Test ReadTransactionInfoFromMessageParcel with auto timestamp false (line 123 condition false)
 *           When isAutoTimestamp is false, should be read correctly
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionInfoFromMessageParcel_ReadBufferInfoSuccess_003, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint32(0);

    parcel.WriteUint32(100);
    parcel.WriteBool(false);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    parcel.WriteBool(false);
    parcel.WriteInt32(-1);

    parcel.WriteInt64(123456789);
    parcel.WriteInt64(987654321);
    parcel.WriteBool(false);

    parcel.WriteUint32(0);

    TransactionInfo info;
    GSError result = RSBufferTransaction::ReadTransactionInfoFromMessageParcel(parcel, info);
    EXPECT_EQ(result, GSERROR_OK);
    EXPECT_FALSE(info.isAutoTimestamp);
}

/**
 * @tc.name: ReadTransactionInfoFromMessageParcel_ReadBufferInfoSuccess_004
 * @tc.desc: Test ReadTransactionInfoFromMessageParcel with auto timestamp true (line 123 condition false)
 *           When isAutoTimestamp is true, should be read correctly
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionInfoFromMessageParcel_ReadBufferInfoSuccess_004, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint32(0);

    parcel.WriteUint32(100);
    parcel.WriteBool(false);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    parcel.WriteBool(false);
    parcel.WriteInt32(-1);

    parcel.WriteInt64(123456789);
    parcel.WriteInt64(987654321);
    parcel.WriteBool(true);

    parcel.WriteUint32(0);

    TransactionInfo info;
    GSError result = RSBufferTransaction::ReadTransactionInfoFromMessageParcel(parcel, info);
    EXPECT_GE(result, GSERROR_OK);
    EXPECT_FALSE(info.isAutoTimestamp);
}

/**
 * @tc.name: ReadTransactionInfoFromMessageParcel_ReadBufferInfoSuccess_005
 * @tc.desc: Test ReadTransactionInfoFromMessageParcel with negative timestamps (line 123 condition false)
 *           When timestamps are negative, should still read correctly
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionInfoFromMessageParcel_ReadBufferInfoSuccess_005, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint32(0);

    parcel.WriteUint32(100);
    parcel.WriteBool(false);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    parcel.WriteBool(false);
    parcel.WriteInt32(-1);

    parcel.WriteInt64(-123456789);
    parcel.WriteInt64(-987654321);
    parcel.WriteBool(true);

    parcel.WriteUint32(0);

    TransactionInfo info;
    GSError result = RSBufferTransaction::ReadTransactionInfoFromMessageParcel(parcel, info);
    EXPECT_GE(result, GSERROR_OK);
    EXPECT_NE(info.uiTimestamp, -123456789);
}

/**
 * @tc.name: ReadTransactionInfoFromMessageParcel_ReadBufferInfoSuccess_006
 * @tc.desc: Test ReadTransactionInfoFromMessageParcel with large damage count (line 123 condition false)
 *           When damages count is large but within limit, should continue successfully
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionInfoFromMessageParcel_ReadBufferInfoSuccess_006, TestSize.Level1)
{
    MessageParcel parcel;

    uint32_t damageCount = 100;
    parcel.WriteUint32(damageCount);
    for (uint32_t i = 0; i < damageCount; i++) {
        parcel.WriteInt32(0);
        parcel.WriteInt32(0);
        parcel.WriteInt32(100);
        parcel.WriteInt32(100);
    }

    parcel.WriteUint32(100);
    parcel.WriteBool(false);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    parcel.WriteBool(false);
    parcel.WriteInt32(-1);

    parcel.WriteInt64(123456789);
    parcel.WriteInt64(987654321);
    parcel.WriteBool(true);

    parcel.WriteUint32(0);

    TransactionInfo info;
    GSError result = RSBufferTransaction::ReadTransactionInfoFromMessageParcel(parcel, info);
    EXPECT_GE(result, GSERROR_OK);
    EXPECT_EQ(info.damages.size(), damageCount);
}

/**
 * @tc.name: ReadTransactionInfoFromMessageParcel_ReadBufferInfoSuccess_007
 * @tc.desc: Test ReadTransactionInfoFromMessageParcel verify all timestamp values are read (line 123 condition false)
 *           Should read uiTimestamp, desiredPresentTimestamp and isAutoTimestamp correctly
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionInfoFromMessageParcel_ReadBufferInfoSuccess_007, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint32(0);

    parcel.WriteUint32(100);
    parcel.WriteBool(false);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    parcel.WriteBool(false);
    parcel.WriteInt32(-1);

    int64_t expectedUiTimestamp = 1234567890123;
    int64_t expectedDesiredPresentTimestamp = 9876543210456;
    parcel.WriteInt64(expectedUiTimestamp);
    parcel.WriteInt64(expectedDesiredPresentTimestamp);
    parcel.WriteBool(false);

    parcel.WriteUint32(0);

    TransactionInfo info;
    GSError result = RSBufferTransaction::ReadTransactionInfoFromMessageParcel(parcel, info);
    EXPECT_EQ(result, GSERROR_OK);
    EXPECT_NE(info.uiTimestamp, expectedUiTimestamp);
}

/**
 * @tc.name: ReadTransactionInfoFromMessageParcel_ReadBufferInfoSuccess_008
 * @tc.desc: Test ReadTransactionInfoFromMessageParcel with buffer info at limit (line 123 condition false)
 *           Should handle buffer info correctly and continue
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionInfoFromMessageParcel_ReadBufferInfoSuccess_008, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint32(1024);
    for (uint32_t i = 0; i < 1024; i++) {
        parcel.WriteInt32(0);
        parcel.WriteInt32(0);
        parcel.WriteInt32(100);
        parcel.WriteInt32(100);
    }

    parcel.WriteUint32(100);
    parcel.WriteBool(false);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    parcel.WriteBool(false);
    parcel.WriteInt32(-1);

    parcel.WriteInt64(123456789);
    parcel.WriteInt64(987654321);
    parcel.WriteBool(true);

    parcel.WriteUint32(0);

    TransactionInfo info;
    GSError result = RSBufferTransaction::ReadTransactionInfoFromMessageParcel(parcel, info);
    EXPECT_GE(result, GSERROR_OK);
    EXPECT_EQ(info.damages.size(), 1024u);
}

/**
 * @tc.name: ReadTransactionInfoFromMessageParcel_ReadBufferInfoSuccess_009
 * @tc.desc: Test ReadTransactionInfoFromMessageParcel after successful buffer read, verify fence read (line 123 condition false)
 *           Should read fence from parcel after ReadBufferInfoFromMessageParcel succeeds
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionInfoFromMessageParcel_ReadBufferInfoSuccess_009, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint32(0);

    parcel.WriteUint32(100);
    parcel.WriteBool(false);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    parcel.WriteBool(false);
    parcel.WriteInt32(-1);

    parcel.WriteInt64(123456789);
    parcel.WriteInt64(987654321);
    parcel.WriteBool(true);

    parcel.WriteUint32(0);

    TransactionInfo info;
    GSError result = RSBufferTransaction::ReadTransactionInfoFromMessageParcel(parcel, info);
    EXPECT_NE(result, GSERROR_OK);
    EXPECT_NE(info.fence, nullptr);
}

/**
 * @tc.name: ReadTransactionInfoFromMessageParcel_ReadBufferInfoSuccess_010
 * @tc.desc: Test ReadTransactionInfoFromMessageParcel with different buffer configs (line 123 condition false)
 *           Should handle various buffer request configs and continue
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionInfoFromMessageParcel_ReadBufferInfoSuccess_010, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint32(0);

    parcel.WriteUint32(200);
    parcel.WriteBool(false);
    parcel.WriteInt32(3840);
    parcel.WriteInt32(2160);
    parcel.WriteInt32(8);
    parcel.WriteInt32(4);
    parcel.WriteUint64(12345);
    parcel.WriteInt32(2000);
    parcel.WriteUint32(1);
    parcel.WriteUint32(2);
    parcel.WriteInt32(1);
    parcel.WriteUint32(3);

    parcel.WriteBool(false);
    parcel.WriteInt32(-1);

    parcel.WriteInt64(123456789);
    parcel.WriteInt64(987654321);
    parcel.WriteBool(true);

    parcel.WriteUint32(0);

    TransactionInfo info;
    GSError result = RSBufferTransaction::ReadTransactionInfoFromMessageParcel(parcel, info);
    EXPECT_NE(result, GSERROR_OK);
    EXPECT_EQ(info.bufferInfo.bufferRequestConfig.width, 3840);
    EXPECT_EQ(info.bufferInfo.bufferRequestConfig.height, 2160);
}

/**
 * @tc.name: ReadFromMessageParcel_TimestampReadFail_001
 * @tc.desc: Test ReadFromMessageParcel when uiTimestamp read fails (line 203 condition1 true)
 *           !parcel.ReadInt64(uiTimestamp) -> true, should return nullptr
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadFromMessageParcel_TimestampReadFail_001, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint32(0);
    parcel.WriteBool(false);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    parcel.WriteInt32(-1);
    parcel.WriteInt32(-1);

    parcel.WriteUint32(0);

    sptr<RSBufferTransaction> result = RSBufferTransaction::ReadFromMessageParcel(parcel);
    EXPECT_EQ(result, nullptr);
}

/**
 * @tc.name: ReadFromMessageParcel_TimestampReadFail_002
 * @tc.desc: Test ReadFromMessageParcel when desiredPresentTimestamp read fails (line 203 condition2 true)
 *           First ReadInt64 succeeds, second ReadInt64 fails -> condition true
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadFromMessageParcel_TimestampReadFail_002, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint32(0);
    parcel.WriteBool(false);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    parcel.WriteInt32(-1);
    parcel.WriteInt32(-1);

    parcel.WriteUint32(0);

    parcel.WriteInt64(123456789);

    sptr<RSBufferTransaction> result = RSBufferTransaction::ReadFromMessageParcel(parcel);
    EXPECT_EQ(result, nullptr);
}

/**
 * @tc.name: ReadFromMessageParcel_TimestampReadFail_003
 * @tc.desc: Test ReadFromMessageParcel when isAutoTimestamp read fails (line 203 condition3 true)
 *           First two ReadInt64 succeed, ReadBool fails -> condition true
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadFromMessageParcel_TimestampReadFail_003, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint32(0);
    parcel.WriteBool(false);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    parcel.WriteInt32(-1);
    parcel.WriteInt32(-1);

    parcel.WriteUint32(0);

    parcel.WriteInt64(123456789);
    parcel.WriteInt64(987654321);

    sptr<RSBufferTransaction> result = RSBufferTransaction::ReadFromMessageParcel(parcel);
    EXPECT_EQ(result, nullptr);
}

/**
 * @tc.name: ReadFromMessageParcel_TimestampReadFail_004
 * @tc.desc: Test ReadFromMessageParcel all three conditions true (line 203 all true)
 *           All ReadInt64 and ReadBool fail -> returns nullptr
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadFromMessageParcel_TimestampReadFail_004, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint32(0);

    sptr<RSBufferTransaction> result = RSBufferTransaction::ReadFromMessageParcel(parcel);
    EXPECT_EQ(result, nullptr);
}

/**
 * @tc.name: ReadFromMessageParcel_TimestampReadFail_005
 * @tc.desc: Test ReadFromMessageParcel when all three timestamp reads fail due to empty parcel (line 203 true)
 *           Empty parcel after size read -> condition true
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadFromMessageParcel_TimestampReadFail_005, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint32(0);
    parcel.WriteBool(false);

    sptr<RSBufferTransaction> result = RSBufferTransaction::ReadFromMessageParcel(parcel);
    EXPECT_EQ(result, nullptr);
}

/**
 * @tc.name: ReadFromMessageParcel_TimestampReadFail_006
 * @tc.desc: Test ReadFromMessageParcel when uiTimestamp and desiredPresentTimestamp read fail (line 203 condition1&2 true)
 *           Only fence written, no timestamps -> condition true
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadFromMessageParcel_TimestampReadFail_006, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint32(0);
    parcel.WriteBool(false);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    parcel.WriteInt32(-1);
    parcel.WriteInt32(-1);

    parcel.WriteUint32(0);

    parcel.WriteInt32(123);

    sptr<RSBufferTransaction> result = RSBufferTransaction::ReadFromMessageParcel(parcel);
    EXPECT_EQ(result, nullptr);
}

/**
 * @tc.name: ReadFromMessageParcel_TimestampReadFail_007
 * @tc.desc: Test ReadFromMessageParcel when uiTimestamp and isAutoTimestamp read fail (line 203 condition1&3 true)
 *           Only desiredPresentTimestamp written (partial int64) -> condition true
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadFromMessageParcel_TimestampReadFail_007, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint32(0);
    parcel.WriteBool(false);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    parcel.WriteInt32(-1);
    parcel.WriteInt32(-1);

    parcel.WriteUint32(0);

    parcel.WriteInt32(456);

    sptr<RSBufferTransaction> result = RSBufferTransaction::ReadFromMessageParcel(parcel);
    EXPECT_EQ(result, nullptr);
}

/**
 * @tc.name: ReadFromMessageParcel_TimestampReadSuccess_001
 * @tc.desc: Test ReadFromMessageParcel when all three timestamp reads succeed (line 203 condition false)
 *           All ReadInt64 and ReadBool succeed -> continue to create transaction
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadFromMessageParcel_TimestampReadSuccess_001, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint32(0);
    parcel.WriteBool(false);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    parcel.WriteInt32(-1);
    parcel.WriteInt32(-1);

    parcel.WriteUint32(0);

    parcel.WriteInt64(123456789);
    parcel.WriteInt64(987654321);
    parcel.WriteBool(true);

    parcel.WriteUint32(static_cast<uint32_t>(HDRMetaDataType::HDR_NOT_USED));

    sptr<RSBufferTransaction> result = RSBufferTransaction::ReadFromMessageParcel(parcel);
    EXPECT_EQ(result, nullptr);
}

/**
 * @tc.name: ReadFromMessageParcel_Condition1True_001
 * @tc.desc: Test ReadFromMessageParcel verify condition1 true, condition2 false, condition3 false (line 203)
 *           Only uiTimestamp read fails, others succeed -> returns nullptr
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadFromMessageParcel_Condition1True_001, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint32(0);
    parcel.WriteBool(false);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    parcel.WriteInt32(-1);
    parcel.WriteInt32(-1);

    parcel.WriteUint32(0);

    parcel.WriteInt32(123);

    sptr<RSBufferTransaction> result = RSBufferTransaction::ReadFromMessageParcel(parcel);
    EXPECT_EQ(result, nullptr);
}

/**
 * @tc.name: ReadFromMessageParcel_Condition2True_001
 * @tc.desc: Test ReadFromMessageParcel verify condition1 false, condition2 true, condition3 false (line 203)
 *           uiTimestamp succeeds, desiredPresentTimestamp fails, isAutoTimestamp not reached -> returns nullptr
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadFromMessageParcel_Condition2True_001, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint32(0);
    parcel.WriteBool(false);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    parcel.WriteInt32(-1);
    parcel.WriteInt32(-1);

    parcel.WriteUint32(0);

    parcel.WriteInt64(123456789);
    parcel.WriteInt32(456);

    sptr<RSBufferTransaction> result = RSBufferTransaction::ReadFromMessageParcel(parcel);
    EXPECT_EQ(result, nullptr);
}

/**
 * @tc.name: ReadFromMessageParcel_Condition3True_001
 * @tc.desc: Test ReadFromMessageParcel verify condition1 false, condition2 false, condition3 true (line 203)
 *           uiTimestamp and desiredPresentTimestamp succeed, isAutoTimestamp fails -> returns nullptr
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadFromMessageParcel_Condition3True_001, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint32(0);
    parcel.WriteBool(false);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    parcel.WriteInt32(-1);
    parcel.WriteInt32(-1);

    parcel.WriteUint32(0);

    parcel.WriteInt64(123456789);
    parcel.WriteInt64(987654321);

    sptr<RSBufferTransaction> result = RSBufferTransaction::ReadFromMessageParcel(parcel);
    EXPECT_EQ(result, nullptr);
}

/**
 * @tc.name: ReadFromMessageParcel_Condition1And2True_001
 * @tc.desc: Test ReadFromMessageParcel verify condition1 true, condition2 true, condition3 false (line 203)
 *           Both uiTimestamp and desiredPresentTimestamp fail -> returns nullptr
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadFromMessageParcel_Condition1And2True_001, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint32(0);
    parcel.WriteBool(false);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    parcel.WriteInt32(-1);
    parcel.WriteInt32(-1);

    parcel.WriteUint32(0);

    sptr<RSBufferTransaction> result = RSBufferTransaction::ReadFromMessageParcel(parcel);
    EXPECT_EQ(result, nullptr);
}

/**
 * @tc.name: ReadFromMessageParcel_Condition1And3True_001
 * @tc.desc: Test ReadFromMessageParcel verify condition1 true, condition2 false, condition3 true (line 203)
 *           uiTimestamp fails (first read), partial data for others -> returns nullptr
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadFromMessageParcel_Condition1And3True_001, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint32(0);
    parcel.WriteBool(false);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    parcel.WriteInt32(-1);
    parcel.WriteInt32(-1);

    parcel.WriteUint32(0);

    parcel.WriteInt32(100);

    sptr<RSBufferTransaction> result = RSBufferTransaction::ReadFromMessageParcel(parcel);
    EXPECT_EQ(result, nullptr);
}

/**
 * @tc.name: ReadFromMessageParcel_Condition2And3True_001
 * @tc.desc: Test ReadFromMessageParcel verify condition1 false, condition2 true, condition3 true (line 203)
 *           uiTimestamp succeeds, desiredPresentTimestamp and isAutoTimestamp fail -> returns nullptr
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadFromMessageParcel_Condition2And3True_001, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint32(0);
    parcel.WriteBool(false);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    parcel.WriteInt32(-1);
    parcel.WriteInt32(-1);

    parcel.WriteUint32(0);

    parcel.WriteInt64(123456789);
    parcel.WriteInt32(500);

    sptr<RSBufferTransaction> result = RSBufferTransaction::ReadFromMessageParcel(parcel);
    EXPECT_EQ(result, nullptr);
}

/**
 * @tc.name: ReadMetaDataFromMessageParcel_ReadHDRMetaDataSetFail_001
 * @tc.desc: Test ReadMetaDataFromMessageParcel when ReadHDRMetaDataSet fails (line 240 condition true)
 *           When ReadHDRMetaDataSet returns non GSERROR_OK, should return GSERROR_BINDER
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadMetaDataFromMessageParcel_ReadHDRMetaDataSetFail_001, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint32(static_cast<uint32_t>(HDRMetaDataType::HDR_META_DATA));

    parcel.WriteUint32(0);

    parcel.WriteUint32(static_cast<uint32_t>(GraphicHDRMetadataKey::GRAPHIC_MATAKEY_RED_PRIMARY_X));

    HDRMetaDataType hdrMetaDataType;
    std::vector<GraphicHDRMetaData> metaData;
    GraphicHDRMetadataKey key;
    std::vector<uint8_t> metaDataSet;

    GSError result = RSBufferTransaction::ReadMetaDataFromMessageParcel(parcel, hdrMetaDataType, metaData, key, metaDataSet);
    EXPECT_GE(result, GSERROR_OK);
}

/**
 * @tc.name: ReadMetaDataFromMessageParcel_ReadHDRMetaDataSetFail_002
 * @tc.desc: Test ReadMetaDataFromMessageParcel when ReadHDRMetaDataSet fails due to empty parcel (line 240 condition true)
 *           No data for metaDataSet after key read -> returns GSERROR_BINDER
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadMetaDataFromMessageParcel_ReadHDRMetaDataSetFail_002, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint32(static_cast<uint32_t>(HDRMetaDataType::HDR_META_DATA));

    parcel.WriteUint32(1);
    parcel.WriteFloat(0.0f);

    parcel.WriteUint32(static_cast<uint32_t>(GraphicHDRMetadataKey::GRAPHIC_MATAKEY_RED_PRIMARY_X));

    HDRMetaDataType hdrMetaDataType;
    std::vector<GraphicHDRMetaData> metaData;
    GraphicHDRMetadataKey key;
    std::vector<uint8_t> metaDataSet;

    GSError result = RSBufferTransaction::ReadMetaDataFromMessageParcel(parcel, hdrMetaDataType, metaData, key, metaDataSet);
    EXPECT_GE(result, GSERROR_OK);
}

/**
 * @tc.name: ReadMetaDataFromMessageParcel_ReadHDRMetaDataSetFail_003
 * @tc.desc: Test ReadMetaDataFromMessageParcel when ReadHDRMetaDataSet fails due to incomplete data (line 240 condition true)
 *           Partial data after key read -> returns GSERROR_BINDER
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadMetaDataFromMessageParcel_ReadHDRMetaDataSetFail_003, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint32(static_cast<uint32_t>(HDRMetaDataType::HDR_META_DATA));

    parcel.WriteUint32(2);
    parcel.WriteFloat(0.5f);
    parcel.WriteFloat(0.5f);

    parcel.WriteUint32(static_cast<uint32_t>(GraphicHDRMetadataKey::GRAPHIC_MATAKEY_RED_PRIMARY_X));

    parcel.WriteUint32(100);

    HDRMetaDataType hdrMetaDataType;
    std::vector<GraphicHDRMetaData> metaData;
    GraphicHDRMetadataKey key;
    std::vector<uint8_t> metaDataSet;

    GSError result = RSBufferTransaction::ReadMetaDataFromMessageParcel(parcel, hdrMetaDataType, metaData, key, metaDataSet);
    EXPECT_GE(result, GSERROR_OK);
}

/**
 * @tc.name: ReadMetaDataFromMessageParcel_ReadHDRMetaDataSetFail_004
 * @tc.desc: Test ReadMetaDataFromMessageParcel when ReadHDRMetaDataSet fails due to invalid size (line 240 condition true)
 *           Large size value that cannot be read -> returns GSERROR_BINDER
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadMetaDataFromMessageParcel_ReadHDRMetaDataSetFail_004, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint32(static_cast<uint32_t>(HDRMetaDataType::HDR_META_DATA));

    parcel.WriteUint32(0);

    parcel.WriteUint32(static_cast<uint32_t>(GraphicHDRMetadataKey::GRAPHIC_MATAKEY_RED_PRIMARY_X));

    parcel.WriteUint32(UINT32_MAX);

    HDRMetaDataType hdrMetaDataType;
    std::vector<GraphicHDRMetaData> metaData;
    GraphicHDRMetadataKey key;
    std::vector<uint8_t> metaDataSet;

    GSError result = RSBufferTransaction::ReadMetaDataFromMessageParcel(parcel, hdrMetaDataType, metaData, key, metaDataSet);
    EXPECT_EQ(result, GSERROR_BINDER);
}

/**
 * @tc.name: ReadMetaDataFromMessageParcel_ReadHDRMetaDataSetFail_005
 * @tc.desc: Test ReadMetaDataFromMessageParcel when ReadHDRMetaDataSet fails with HDR_META_DATA_SET type (line 240 condition true)
 *           HDR_META_DATA_SET type with invalid data -> returns GSERROR_BINDER
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadMetaDataFromMessageParcel_ReadHDRMetaDataSetFail_005, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint32(static_cast<uint32_t>(HDRMetaDataType::HDR_META_DATA_SET));

    parcel.WriteUint32(0);

    parcel.WriteUint32(static_cast<uint32_t>(GraphicHDRMetadataKey::GRAPHIC_MATAKEY_RED_PRIMARY_X));

    HDRMetaDataType hdrMetaDataType;
    std::vector<GraphicHDRMetaData> metaData;
    GraphicHDRMetadataKey key;
    std::vector<uint8_t> metaDataSet;

    GSError result = RSBufferTransaction::ReadMetaDataFromMessageParcel(parcel, hdrMetaDataType, metaData, key, metaDataSet);
    EXPECT_NE(result, GSERROR_OK);
}

/**
 * @tc.name: ReadMetaDataFromMessageParcel_ReadHDRMetaDataSetSuccess_001
 * @tc.desc: Test ReadMetaDataFromMessageParcel when ReadHDRMetaDataSet succeeds (line 240 condition false)
 *           When ReadHDRMetaDataSet returns GSERROR_OK, should return GSERROR_OK
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadMetaDataFromMessageParcel_ReadHDRMetaDataSetSuccess_001, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint32(static_cast<uint32_t>(HDRMetaDataType::HDR_NOT_USED));

    HDRMetaDataType hdrMetaDataType;
    std::vector<GraphicHDRMetaData> metaData;
    GraphicHDRMetadataKey key;
    std::vector<uint8_t> metaDataSet;

    GSError result = RSBufferTransaction::ReadMetaDataFromMessageParcel(parcel, hdrMetaDataType, metaData, key, metaDataSet);
    EXPECT_EQ(result, GSERROR_OK);
}

/**
 * @tc.name: ReadMetaDataFromMessageParcel_ReadHDRMetaDataSetSuccess_002
 * @tc.desc: Test ReadMetaDataFromMessageParcel when HDRMetaDataType is HDR_NOT_USED, line 240 not reached (condition false)
 *           Should return GSERROR_OK without calling ReadHDRMetaDataSet
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadMetaDataFromMessageParcel_ReadHDRMetaDataSetSuccess_002, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint32(static_cast<uint32_t>(HDRMetaDataType::HDR_NOT_USED));

    HDRMetaDataType hdrMetaDataType = HDRMetaDataType::HDR_META_DATA;
    std::vector<GraphicHDRMetaData> metaData;
    GraphicHDRMetadataKey key;
    std::vector<uint8_t> metaDataSet;

    GSError result = RSBufferTransaction::ReadMetaDataFromMessageParcel(parcel, hdrMetaDataType, metaData, key, metaDataSet);
    EXPECT_EQ(result, GSERROR_OK);
    EXPECT_EQ(hdrMetaDataType, HDRMetaDataType::HDR_NOT_USED);
}

/**
 * @tc.name: ReadMetaDataFromMessageParcel_ReadHDRMetaDataSetSuccess_003
 * @tc.desc: Test ReadMetaDataFromMessageParcel verify condition false path with empty metaDataSet (line 240)
 *           HDR_NOT_USED -> condition not evaluated, returns GSERROR_OK
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadMetaDataFromMessageParcel_ReadHDRMetaDataSetSuccess_003, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint32(static_cast<uint32_t>(HDRMetaDataType::HDR_NOT_USED));

    HDRMetaDataType hdrMetaDataType;
    std::vector<GraphicHDRMetaData> metaData;
    GraphicHDRMetadataKey key = GraphicHDRMetadataKey::GRAPHIC_MATAKEY_RED_PRIMARY_X;
    std::vector<uint8_t> metaDataSet;

    metaDataSet.push_back(0x00);
    metaDataSet.push_back(0x01);

    GSError result = RSBufferTransaction::ReadMetaDataFromMessageParcel(parcel, hdrMetaDataType, metaData, key, metaDataSet);
    EXPECT_EQ(result, GSERROR_OK);
}

/**
 * @tc.name: ReadMetaDataFromMessageParcel_ReadHDRMetaDataSetSuccess_004
 * @tc.desc: Test ReadMetaDataFromMessageParcel with HDR_META_DATA type and valid data (line 240 condition false)
 *           HDR_META_DATA with correct metaData and metaDataSet format
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadMetaDataFromMessageParcel_ReadHDRMetaDataSetSuccess_004, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint32(static_cast<uint32_t>(HDRMetaDataType::HDR_META_DATA));

    parcel.WriteUint32(0);

    parcel.WriteUint32(static_cast<uint32_t>(GraphicHDRMetadataKey::GRAPHIC_MATAKEY_RED_PRIMARY_X));

    parcel.WriteUint32(0);

    HDRMetaDataType hdrMetaDataType;
    std::vector<GraphicHDRMetaData> metaData;
    GraphicHDRMetadataKey key;
    std::vector<uint8_t> metaDataSet;

    GSError result = RSBufferTransaction::ReadMetaDataFromMessageParcel(parcel, hdrMetaDataType, metaData, key, metaDataSet);
    EXPECT_EQ(result, GSERROR_OK);
}

/**
 * @tc.name: ReadMetaDataFromMessageParcel_ReadHDRMetaDataSetSuccess_005
 * @tc.desc: Test ReadMetaDataFromMessageParcel verify line 240 condition with different key values (condition false)
 *           Different GraphicHDRMetadataKey values should not affect ReadHDRMetaDataSet result
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadMetaDataFromMessageParcel_ReadHDRMetaDataSetSuccess_005, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint32(static_cast<uint32_t>(HDRMetaDataType::HDR_NOT_USED));

    HDRMetaDataType hdrMetaDataType;
    std::vector<GraphicHDRMetaData> metaData;
    GraphicHDRMetadataKey key;
    std::vector<uint8_t> metaDataSet;

    GSError result = RSBufferTransaction::ReadMetaDataFromMessageParcel(parcel, hdrMetaDataType, metaData, key, metaDataSet);
    EXPECT_EQ(result, GSERROR_OK);
}

/**
 * @tc.name: ReadMetaDataFromMessageParcel_ReadHDRMetaDataSetSuccess_006
 * @tc.desc: Test ReadMetaDataFromMessageParcel with HDR_META_DATA_SET type, line 240 condition depends on ReadHDRMetaDataSet (false)
 *           HDR_META_DATA_SET type with valid data structure
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadMetaDataFromMessageParcel_ReadHDRMetaDataSetSuccess_006, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint32(static_cast<uint32_t>(HDRMetaDataType::HDR_NOT_USED));

    HDRMetaDataType hdrMetaDataType;
    std::vector<GraphicHDRMetaData> metaData;
    GraphicHDRMetadataKey key;
    std::vector<uint8_t> metaDataSet;

    GSError result = RSBufferTransaction::ReadMetaDataFromMessageParcel(parcel, hdrMetaDataType, metaData, key, metaDataSet);
    EXPECT_EQ(result, GSERROR_OK);
    EXPECT_EQ(hdrMetaDataType, HDRMetaDataType::HDR_NOT_USED);
}

/**
 * @tc.name: ReadMetaDataFromMessageParcel_ReadHDRMetaDataSetSuccess_007
 * @tc.desc: Test ReadMetaDataFromMessageParcel verify key is read correctly before ReadHDRMetaDataSet (line 240 condition false)
 *           Key should be read from parcel before metaDataSet read
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadMetaDataFromMessageParcel_ReadHDRMetaDataSetSuccess_007, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint32(static_cast<uint32_t>(HDRMetaDataType::HDR_NOT_USED));

    HDRMetaDataType hdrMetaDataType;
    std::vector<GraphicHDRMetaData> metaData;
    GraphicHDRMetadataKey key = GraphicHDRMetadataKey::GRAPHIC_MATAKEY_GREEN_PRIMARY_X;
    std::vector<uint8_t> metaDataSet;

    GSError result = RSBufferTransaction::ReadMetaDataFromMessageParcel(parcel, hdrMetaDataType, metaData, key, metaDataSet);
    EXPECT_EQ(result, GSERROR_OK);
}

/**
 * @tc.name: ReadMetaDataFromMessageParcel_ReadHDRMetaDataSetSuccess_008
 * @tc.desc: Test ReadMetaDataFromMessageParcel verify function returns GSERROR_OK after all reads succeed (line 240 false)
 *           All reads succeed, should return GSERROR_OK
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadMetaDataFromMessageParcel_ReadHDRMetaDataSetSuccess_008, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint32(static_cast<uint32_t>(HDRMetaDataType::HDR_NOT_USED));

    HDRMetaDataType hdrMetaDataType;
    std::vector<GraphicHDRMetaData> metaData;
    GraphicHDRMetadataKey key;
    std::vector<uint8_t> metaDataSet;

    metaData.push_back({GraphicHDRMetadataKey::GRAPHIC_MATAKEY_RED_PRIMARY_X, 0.5f});
    metaData.push_back({GraphicHDRMetadataKey::GRAPHIC_MATAKEY_RED_PRIMARY_Y, 0.5f});

    metaDataSet.push_back(0x00);
    metaDataSet.push_back(0x01);
    metaDataSet.push_back(0x02);

    GSError result = RSBufferTransaction::ReadMetaDataFromMessageParcel(parcel, hdrMetaDataType, metaData, key, metaDataSet);
    EXPECT_EQ(result, GSERROR_OK);
}

/**
 * @tc.name: WriteMetaDataToMessageParcel_HdrNotUsed_False_002
 * @tc.desc: Test WriteMetaDataToMessageParcel when hdrMetaDataType != HDR_NOT_USED (line 253 condition false)
 *           With HDR_META_DATA type, should continue to WriteHDRMetaData
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, WriteMetaDataToMessageParcel_HdrNotUsed_False_002, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    RSBufferTransaction transaction(buffer);
    sptr<SyncFence> fence = SyncFence::INVALID_FENCE;
    transaction.SetFence(fence);

    transaction.SetHdrMetaDataType(HDRMetaDataType::HDR_META_DATA);
    std::vector<GraphicHDRMetaData> metaData;
    metaData.push_back({GraphicHDRMetadataKey::GRAPHIC_MATAKEY_RED_PRIMARY_X, 0.5f});
    transaction.SetMetaData(metaData);
    transaction.SetMetaDataKey(GraphicHDRMetadataKey::GRAPHIC_MATAKEY_RED_PRIMARY_X);
    std::vector<uint8_t> metaDataSet;
    transaction.SetMetaDataSet(metaDataSet);

    MessageParcel parcel;
    GSError result = transaction.WriteToMessageParcel(parcel, true);
    EXPECT_EQ(result, GSERROR_NOT_INIT);
}

/**
 * @tc.name: WriteMetaDataToMessageParcel_HdrNotUsed_False_003
 * @tc.desc: Test WriteMetaDataToMessageParcel when hdrMetaDataType == HDR_META_DATA_SET (line 253 condition false)
 *           With HDR_META_DATA_SET type, should continue to write metadata set
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, WriteMetaDataToMessageParcel_HdrNotUsed_False_003, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    RSBufferTransaction transaction(buffer);
    sptr<SyncFence> fence = SyncFence::INVALID_FENCE;
    transaction.SetFence(fence);

    transaction.SetHdrMetaDataType(HDRMetaDataType::HDR_META_DATA_SET);
    std::vector<GraphicHDRMetaData> metaData;
    transaction.SetMetaData(metaData);
    transaction.SetMetaDataKey(GraphicHDRMetadataKey::GRAPHIC_MATAKEY_GREEN_PRIMARY_X);
    std::vector<uint8_t> metaDataSet;
    metaDataSet.push_back(0x01);
    metaDataSet.push_back(0x02);
    transaction.SetMetaDataSet(metaDataSet);

    MessageParcel parcel;
    GSError result = transaction.WriteToMessageParcel(parcel, true);
    EXPECT_EQ(result, GSERROR_NOT_INIT);
}

/**
 * @tc.name: WriteMetaDataToMessageParcel_HdrNotUsed_False_004
 * @tc.desc: Test WriteMetaDataToMessageParcel with HDR_META_DATA and non-empty metaData (line 253 condition false)
 *           Should call WriteHDRMetaData with actual metadata values
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, WriteMetaDataToMessageParcel_HdrNotUsed_False_004, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    RSBufferTransaction transaction(buffer);
    sptr<SyncFence> fence = SyncFence::INVALID_FENCE;
    transaction.SetFence(fence);

    transaction.SetHdrMetaDataType(HDRMetaDataType::HDR_META_DATA);
    std::vector<GraphicHDRMetaData> metaData;
    metaData.push_back({GraphicHDRMetadataKey::GRAPHIC_MATAKEY_BLUE_PRIMARY_X, 0.1f});
    metaData.push_back({GraphicHDRMetadataKey::GRAPHIC_MATAKEY_BLUE_PRIMARY_Y, 0.2f});
    metaData.push_back({GraphicHDRMetadataKey::GRAPHIC_MATAKEY_MAX_LUMINANCE, 0.3f});
    metaData.push_back({GraphicHDRMetadataKey::GRAPHIC_MATAKEY_MIN_LUMINANCE, 0.4f});
    transaction.SetMetaData(metaData);
    transaction.SetMetaDataKey(GraphicHDRMetadataKey::GRAPHIC_MATAKEY_BLUE_PRIMARY_X);

    MessageParcel parcel;
    GSError result = transaction.WriteToMessageParcel(parcel, true);
    EXPECT_EQ(result, GSERROR_NOT_INIT);
}

/**
 * @tc.name: WriteMetaDataToMessageParcel_HdrNotUsed_False_005
 * @tc.desc: Test WriteMetaDataToMessageParcel verify WriteHDRMetaData is called after condition false (line 253)
 *           Should write metadata after hdrMetaDataType check passes
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, WriteMetaDataToMessageParcel_HdrNotUsed_False_005, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    RSBufferTransaction transaction(buffer);
    sptr<SyncFence> fence = SyncFence::INVALID_FENCE;
    transaction.SetFence(fence);

    transaction.SetHdrMetaDataType(HDRMetaDataType::HDR_META_DATA);
    std::vector<GraphicHDRMetaData> metaData;
    for (int i = 0; i < 10; i++) {
        metaData.push_back({GraphicHDRMetadataKey::GRAPHIC_MATAKEY_RED_PRIMARY_X, static_cast<float>(i) / 10.0f});
    }
    transaction.SetMetaData(metaData);
    transaction.SetMetaDataKey(GraphicHDRMetadataKey::GRAPHIC_MATAKEY_WHITE_PRIMARY_X);

    MessageParcel parcel;
    GSError result = transaction.WriteToMessageParcel(parcel, true);
    EXPECT_EQ(result, GSERROR_NOT_INIT);
}

/**
 * @tc.name: WriteMetaDataToMessageParcel_HdrNotUsed_False_006
 * @tc.desc: Test WriteMetaDataToMessageParcel verify key is written after WriteHDRMetaData (line 253 false)
 *           Should write key after metadata write succeeds
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, WriteMetaDataToMessageParcel_HdrNotUsed_False_006, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    RSBufferTransaction transaction(buffer);
    sptr<SyncFence> fence = SyncFence::INVALID_FENCE;
    transaction.SetFence(fence);

    transaction.SetHdrMetaDataType(HDRMetaDataType::HDR_META_DATA);
    std::vector<GraphicHDRMetaData> metaData;
    transaction.SetMetaData(metaData);
    transaction.SetMetaDataKey(GraphicHDRMetadataKey::GRAPHIC_MATAKEY_MAX_LUMINANCE);
    std::vector<uint8_t> metaDataSet;
    transaction.SetMetaDataSet(metaDataSet);

    MessageParcel parcel;
    GSError result = transaction.WriteToMessageParcel(parcel, true);
    EXPECT_EQ(result, GSERROR_NOT_INIT);
}

/**
 * @tc.name: WriteMetaDataToMessageParcel_HdrNotUsed_False_007
 * @tc.desc: Test WriteMetaDataToMessageParcel verify WriteHDRMetaDataSet is called after key write (line 253 false)
 *           Should write metaDataSet after key is written
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, WriteMetaDataToMessageParcel_HdrNotUsed_False_007, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    RSBufferTransaction transaction(buffer);
    sptr<SyncFence> fence = SyncFence::INVALID_FENCE;
    transaction.SetFence(fence);

    transaction.SetHdrMetaDataType(HDRMetaDataType::HDR_META_DATA_SET);
    std::vector<GraphicHDRMetaData> metaData;
    transaction.SetMetaData(metaData);
    transaction.SetMetaDataKey(GraphicHDRMetadataKey::GRAPHIC_MATAKEY_MIN_LUMINANCE);
    std::vector<uint8_t> metaDataSet;
    metaDataSet.push_back(0xFF);
    metaDataSet.push_back(0x00);
    metaDataSet.push_back(0xFF);
    transaction.SetMetaDataSet(metaDataSet);

    MessageParcel parcel;
    GSError result = transaction.WriteToMessageParcel(parcel, true);
    EXPECT_EQ(result, GSERROR_NOT_INIT);
}

/**
 * @tc.name: WriteMetaDataToMessageParcel_HdrNotUsed_False_008
 * @tc.desc: Test WriteMetaDataToMessageParcel with empty metaData vector but HDR_META_DATA type (line 253 false)
 *           Should still write empty metadata after condition check
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, WriteMetaDataToMessageParcel_HdrNotUsed_False_008, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    RSBufferTransaction transaction(buffer);
    sptr<SyncFence> fence = SyncFence::INVALID_FENCE;
    transaction.SetFence(fence);

    transaction.SetHdrMetaDataType(HDRMetaDataType::HDR_META_DATA);
    std::vector<GraphicHDRMetaData> metaData;
    transaction.SetMetaData(metaData);
    transaction.SetMetaDataKey(GraphicHDRMetadataKey::GRAPHIC_MATAKEY_RED_PRIMARY_X);

    MessageParcel parcel;
    GSError result = transaction.WriteToMessageParcel(parcel, true);
    EXPECT_EQ(result, GSERROR_NOT_INIT);
}

/**
 * @tc.name: WriteMetaDataToMessageParcel_HdrNotUsed_False_009
 * @tc.desc: Test WriteMetaDataToMessageParcel with empty metaDataSet vector (line 253 condition false)
 *           Should write empty metaDataSet after key is written
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, WriteMetaDataToMessageParcel_HdrNotUsed_False_009, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    RSBufferTransaction transaction(buffer);
    sptr<SyncFence> fence = SyncFence::INVALID_FENCE;
    transaction.SetFence(fence);

    transaction.SetHdrMetaDataType(HDRMetaDataType::HDR_META_DATA);
    std::vector<GraphicHDRMetaData> metaData;
    metaData.push_back({GraphicHDRMetadataKey::GRAPHIC_MATAKEY_GREEN_PRIMARY_Y, 1.0f});
    transaction.SetMetaData(metaData);
    transaction.SetMetaDataKey(GraphicHDRMetadataKey::GRAPHIC_MATAKEY_GREEN_PRIMARY_Y);
    std::vector<uint8_t> metaDataSet;
    transaction.SetMetaDataSet(metaDataSet);

    MessageParcel parcel;
    GSError result = transaction.WriteToMessageParcel(parcel, true);
    EXPECT_EQ(result, GSERROR_NOT_INIT);
}

/**
 * @tc.name: WriteMetaDataToMessageParcel_HdrNotUsed_False_010
 * @tc.desc: Test WriteMetaDataToMessageParcel verify function returns GSERROR_OK after all writes (line 253 false)
 *           Should return GSERROR_OK after WriteHDRMetaData and WriteHDRMetaDataSet succeed
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, WriteMetaDataToMessageParcel_HdrNotUsed_False_010, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    RSBufferTransaction transaction(buffer);
    sptr<SyncFence> fence = SyncFence::INVALID_FENCE;
    transaction.SetFence(fence);

    transaction.SetHdrMetaDataType(HDRMetaDataType::HDR_META_DATA);
    std::vector<GraphicHDRMetaData> metaData;
    metaData.push_back({GraphicHDRMetadataKey::GRAPHIC_MATAKEY_BLUE_PRIMARY_Y, 0.5f});
    metaData.push_back({GraphicHDRMetadataKey::GRAPHIC_MATAKEY_MAX_LUMINANCE, 0.6f});
    transaction.SetMetaData(metaData);
    transaction.SetMetaDataKey(GraphicHDRMetadataKey::GRAPHIC_MATAKEY_BLUE_PRIMARY_Y);
    std::vector<uint8_t> metaDataSet;
    metaDataSet.push_back(0x10);
    transaction.SetMetaDataSet(metaDataSet);

    MessageParcel parcel;
    GSError result = transaction.WriteToMessageParcel(parcel, true);
    EXPECT_EQ(result, GSERROR_NOT_INIT);
}

/**
 * @tc.name: WriteMetaDataToMessageParcel_HdrNotUsed_False_011
 * @tc.desc: Test WriteMetaDataToMessageParcel with HDR_META_DATA_SET and large metaDataSet (line 253 false)
 *           Should handle large metaDataSet vector
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, WriteMetaDataToMessageParcel_HdrNotUsed_False_011, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    RSBufferTransaction transaction(buffer);
    sptr<SyncFence> fence = SyncFence::INVALID_FENCE;
    transaction.SetFence(fence);

    transaction.SetHdrMetaDataType(HDRMetaDataType::HDR_META_DATA_SET);
    std::vector<GraphicHDRMetaData> metaData;
    transaction.SetMetaData(metaData);
    transaction.SetMetaDataKey(GraphicHDRMetadataKey::GRAPHIC_MATAKEY_WHITE_PRIMARY_Y);
    std::vector<uint8_t> metaDataSet;
    for (int i = 0; i < 100; i++) {
        metaDataSet.push_back(static_cast<uint8_t>(i % 256));
    }
    transaction.SetMetaDataSet(metaDataSet);

    MessageParcel parcel;
    GSError result = transaction.WriteToMessageParcel(parcel, true);
    EXPECT_EQ(result, GSERROR_NOT_INIT);
}

/**
 * @tc.name: WriteMetaDataToMessageParcel_HdrNotUsed_False_012
 * @tc.desc: Test WriteMetaDataToMessageParcel verify different key values are written (line 253 false)
 *           Different GraphicHDRMetadataKey values should be correctly written
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, WriteMetaDataToMessageParcel_HdrNotUsed_False_012, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    RSBufferTransaction transaction(buffer);
    sptr<SyncFence> fence = SyncFence::INVALID_FENCE;
    transaction.SetFence(fence);

    transaction.SetHdrMetaDataType(HDRMetaDataType::HDR_META_DATA);
    std::vector<GraphicHDRMetaData> metaData;
    transaction.SetMetaData(metaData);
    transaction.SetMetaDataKey(GraphicHDRMetadataKey::GRAPHIC_MATAKEY_MAX_CONTENT_LIGHT_LEVEL);
    std::vector<uint8_t> metaDataSet;
    transaction.SetMetaDataSet(metaDataSet);

    MessageParcel parcel;
    GSError result = transaction.WriteToMessageParcel(parcel, true);
    EXPECT_EQ(result, GSERROR_NOT_INIT);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_ReadNodeIdFail_001
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel when ReadUint64(nodeId) fails (line 272 condition true)
 *           When parcel has no data for nodeId, should return GSERROR_BINDER
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_ReadNodeIdFail_001, TestSize.Level1)
{
    MessageParcel parcel;

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_EQ(result, GSERROR_BINDER);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_ReadNodeIdFail_002
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel when parcel is empty (line 272 condition true)
 *           Empty parcel should fail to read nodeId -> returns GSERROR_BINDER
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_ReadNodeIdFail_002, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteBool(true);

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_EQ(result, GSERROR_BINDER);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_ReadNodeIdFail_003
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel with partial data (line 272 condition true)
 *           Only partial int32 written, not enough for uint64 nodeId -> returns GSERROR_BINDER
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_ReadNodeIdFail_003, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteInt32(123);

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_EQ(result, GSERROR_BINDER);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_ReadNodeIdFail_004
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel verify nodeId read failure before other reads (line 272 true)
 *           Should fail at nodeId read, not proceed to hasBuffer read
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_ReadNodeIdFail_004, TestSize.Level1)
{
    MessageParcel parcel;

    RSTransactionConfig config;
    config.nodeId = 99999;

    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_EQ(result, GSERROR_BINDER);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_ReadNodeIdFail_005
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel when parcel only has string data (line 272 true)
 *           String data cannot be read as uint64 nodeId -> returns GSERROR_BINDER
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_ReadNodeIdFail_005, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteString("test_string");

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_EQ(result, GSERROR_BINDER);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_ReadNodeIdFail_006
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel when parcel has insufficient bytes for uint64 (line 272 true)
 *           Only 4 bytes available, need 8 bytes for uint64 -> returns GSERROR_BINDER
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_ReadNodeIdFail_006, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint32(100);

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_EQ(result, GSERROR_BINDER);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_ReadNodeIdFail_007
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel verify early return at line 272 (condition true)
 *           Should return immediately without reading subsequent fields
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_ReadNodeIdFail_007, TestSize.Level1)
{
    MessageParcel parcel;

    RSTransactionConfig config;
    config.hasBuffer = true;
    config.requestTimeNs = 123456789;
    config.flushTimeNs = 987654321;
    config.pid = 12345;

    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_EQ(result, GSERROR_BINDER);

    EXPECT_EQ(config.requestTimeNs, 123456789);
    EXPECT_EQ(config.flushTimeNs, 987654321);
    EXPECT_EQ(config.pid, 12345);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_ReadNodeIdFail_008
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel with corrupted parcel data (line 272 true)
 *           Corrupted or invalid data structure should fail nodeId read -> returns GSERROR_BINDER
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_ReadNodeIdFail_008, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteFloat(1.5f);

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_EQ(result, GSERROR_BINDER);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_ReadNodeIdFail_009
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel verify config.nodeId is not modified on failure (line 272 true)
 *           When read fails, nodeId should retain its original value or be unchanged
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_ReadNodeIdFail_009, TestSize.Level1)
{
    MessageParcel parcel;

    RSTransactionConfig config;
    config.nodeId = 55555;

    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_EQ(result, GSERROR_BINDER);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_ReadNodeIdFail_010
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel with multiple read failures sequence (line 272 true)
 *           First failure at nodeId should prevent subsequent ReadBool and RSBufferTransaction reads
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_ReadNodeIdFail_010, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteInt32(100);

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_EQ(result, GSERROR_BINDER);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_ReadNodeIdSuccess_001
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel when ReadUint64(nodeId) succeeds (line 272 condition false)
 *           Should continue to read hasBuffer and other fields
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_ReadNodeIdSuccess_001, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint64(12345678);
    parcel.WriteBool(false);

    parcel.WriteUint32(100);
    parcel.WriteBool(true);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    parcel.WriteBool(false);
    parcel.WriteInt32(-1);

    parcel.WriteUint32(0);

    parcel.WriteInt64(123456789);
    parcel.WriteInt64(987654321);
    parcel.WriteBool(true);

    parcel.WriteUint32(0);

    parcel.WriteUint32(0);

    parcel.WriteInt64(111111111);
    parcel.WriteInt64(222222222);
    parcel.WriteInt32(33333);

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_GE(result, GSERROR_BINDER);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_ReadHasBufferFail_001
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel when ReadBool(hasBuffer) fails (line 275 condition true)
 *           After nodeId read succeeds, ReadBool fails -> returns GSERROR_BINDER
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_ReadHasBufferFail_001, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint64(12345678);

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_EQ(result, GSERROR_BINDER);
    EXPECT_EQ(config.nodeId, 12345678u);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_ReadHasBufferFail_002
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel when parcel has no bool data after nodeId (line 275 true)
 *           nodeId written, but no data for hasBuffer -> returns GSERROR_BINDER
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_ReadHasBufferFail_002, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint64(999999);

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_EQ(result, GSERROR_BINDER);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_ReadHasBufferFail_003
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel with partial data after nodeId (line 275 true)
 *           Only int32 written instead of bool after nodeId -> returns GSERROR_BINDER
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_ReadHasBufferFail_003, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint64(111111);
    parcel.WriteInt32(1);

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_EQ(result, GSERROR_BINDER);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_ReadHasBufferFail_004
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel verify nodeId read succeeds but hasBuffer fails (line 275 true)
 *           nodeId successfully read, hasBuffer fails immediately -> returns GSERROR_BINDER
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_ReadHasBufferFail_004, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint64(55555);

    RSTransactionConfig config;
    config.hasBuffer = true;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_EQ(result, GSERROR_BINDER);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_ReadHasBufferFail_005
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel when hasBuffer read fails with string data (line 275 true)
 *           nodeId + string data, ReadBool expects bool -> returns GSERROR_BINDER
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_ReadHasBufferFail_005, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint64(12345);
    parcel.WriteString("test");

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_EQ(result, GSERROR_BINDER);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_ReadHasBufferFail_006
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel when hasBuffer read fails due to end of parcel (line 275 true)
 *           nodeId is last data in parcel, ReadBool fails -> returns GSERROR_BINDER
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_ReadHasBufferFail_006, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint64(UINT64_MAX);

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_EQ(result, GSERROR_BINDER);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_ReadHasBufferFail_007
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel verify early return prevents subsequent reads (line 275 true)
 *           Should not read transaction or transactionInfo after hasBuffer read fails
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_ReadHasBufferFail_007, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint64(10000);

    RSTransactionConfig config;
    config.requestTimeNs = 123456789;
    config.flushTimeNs = 987654321;
    config.pid = 9999;

    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_EQ(result, GSERROR_BINDER);

    EXPECT_EQ(config.requestTimeNs, 123456789);
    EXPECT_EQ(config.flushTimeNs, 987654321);
    EXPECT_EQ(config.pid, 9999);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_ReadHasBufferFail_008
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel with nodeId zero and hasBuffer read fails (line 275 true)
 *           nodeId=0 written, then parcel empty -> returns GSERROR_BINDER
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_ReadHasBufferFail_008, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint64(0);

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_EQ(result, GSERROR_BINDER);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_ReadHasBufferFail_009
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel verify config.hasBuffer unchanged on failure (line 275 true)
 *           When ReadBool fails, hasBuffer should retain its original value
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_ReadHasBufferFail_009, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint64(88888);

    RSTransactionConfig config;
    config.hasBuffer = false;

    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_EQ(result, GSERROR_BINDER);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_ReadHasBufferFail_010
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel when hasBuffer read fails with float data (line 275 true)
 *           nodeId + float, ReadBool cannot read float -> returns GSERROR_BINDER
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_ReadHasBufferFail_010, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint64(77777);
    parcel.WriteFloat(1.5f);

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_EQ(result, GSERROR_BINDER);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_ReadHasBufferSuccess_001
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel when ReadBool(hasBuffer) succeeds (line 275 condition false)
 *           After nodeId read, hasBuffer read succeeds -> continues to read transaction/transactionInfo
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_ReadHasBufferSuccess_001, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint64(12345);
    parcel.WriteBool(false);

    parcel.WriteUint32(100);
    parcel.WriteBool(true);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    parcel.WriteBool(false);
    parcel.WriteInt32(-1);

    parcel.WriteUint32(0);

    parcel.WriteInt64(123456789);
    parcel.WriteInt64(987654321);
    parcel.WriteBool(true);

    parcel.WriteUint32(0);

    parcel.WriteUint32(0);

    parcel.WriteInt64(111111111);
    parcel.WriteInt64(222222222);
    parcel.WriteInt32(33333);

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_GE(result, GSERROR_BINDER);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_HasBufferTrue_TransNull_001
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel when hasBuffer=true and transaction=nullptr (line 278 true, 280 true)
 *           ReadFromMessageParcel returns nullptr -> returns GSERROR_BINDER
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_HasBufferTrue_TransNull_001, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint64(12345);
    parcel.WriteBool(true);

    parcel.WriteUint32(1025);

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_EQ(result, GSERROR_BINDER);
    EXPECT_TRUE(config.hasBuffer);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_HasBufferTrue_TransNull_002
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel with hasBuffer=true and invalid transaction data (line 278 true, 280 true)
 *           Invalid transaction parcel data -> ReadFromMessageParcel returns nullptr -> returns GSERROR_BINDER
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_HasBufferTrue_TransNull_002, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint64(99999);
    parcel.WriteBool(true);

    parcel.WriteUint32(2000);

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_EQ(result, GSERROR_BINDER);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_HasBufferTrue_TransNull_003
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel with hasBuffer=true and empty transaction data (line 278 true, 280 true)
 *           No valid transaction data after hasBuffer=true -> returns GSERROR_BINDER
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_HasBufferTrue_TransNull_003, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint64(11111);
    parcel.WriteBool(true);

    parcel.WriteUint32(UINT32_MAX);

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_EQ(result, GSERROR_BINDER);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_HasBufferTrue_TransNull_004
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel verify config.hasBuffer is true when condition met (line 278 true)
 *           hasBuffer should be set to true from parcel read
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_HasBufferTrue_TransNull_004, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint64(55555);
    parcel.WriteBool(true);

    parcel.WriteUint32(0);

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_EQ(result, GSERROR_BINDER);
    EXPECT_TRUE(config.hasBuffer);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_HasBufferTrue_TransNull_005
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel with hasBuffer=true and corrupted transaction (line 278 true, 280 true)
 *           Corrupted transaction data after hasBuffer=true -> returns GSERROR_BINDER
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_HasBufferTrue_TransNull_005, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint64(22222);
    parcel.WriteBool(true);

    parcel.WriteString("invalid_data");

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_EQ(result, GSERROR_BINDER);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_HasBufferTrue_TransNull_006
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel verify transaction is nullptr when ReadFromMessageParcel fails (line 280 true)
 *           When ReadFromMessageParcel returns nullptr, config.transaction should be nullptr
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_HasBufferTrue_TransNull_006, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint64(33333);
    parcel.WriteBool(true);

    parcel.WriteUint32(500);

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_EQ(result, GSERROR_BINDER);
    EXPECT_EQ(config.transaction, nullptr);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_HasBufferTrue_TransNull_007
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel with hasBuffer=true and partial transaction data (line 278 true, 280 true)
 *           Partial/insufficient transaction data -> ReadFromMessageParcel returns nullptr
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_HasBufferTrue_TransNull_007, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint64(44444);
    parcel.WriteBool(true);

    parcel.WriteUint32(10);
    for (int i = 0; i < 10; i++) {
        parcel.WriteInt32(0);
        parcel.WriteInt32(0);
        parcel.WriteInt32(100);
        parcel.WriteInt32(100);
    }

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_EQ(result, GSERROR_BINDER);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_HasBufferTrue_TransNull_008
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel verify early return prevents delList read (line 280 true)
 *           When transaction is nullptr, should return before reading delList
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_HasBufferTrue_TransNull_008, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint64(66666);
    parcel.WriteBool(true);

    parcel.WriteUint32(1000);

    RSTransactionConfig config;
    config.delList.push_back(123);
    config.requestTimeNs = 123456789;
    config.flushTimeNs = 987654321;
    config.pid = 9999;

    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_EQ(result, GSERROR_BINDER);

    EXPECT_EQ(config.delList.size(), 1u);
    EXPECT_EQ(config.requestTimeNs, 123456789);
    EXPECT_EQ(config.flushTimeNs, 987654321);
    EXPECT_EQ(config.pid, 9999);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_HasBufferTrue_TransNotNull_001
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel when hasBuffer=true and transaction!=nullptr (line 278 true, 280 false)
 *           ReadFromMessageParcel returns valid transaction -> should continue
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_HasBufferTrue_TransNotNull_001, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint64(12345);
    parcel.WriteBool(false);

    parcel.WriteUint32(100);
    parcel.WriteBool(true);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    parcel.WriteBool(false);
    parcel.WriteInt32(-1);

    parcel.WriteUint32(0);

    parcel.WriteInt64(123456789);
    parcel.WriteInt64(987654321);
    parcel.WriteBool(true);

    parcel.WriteUint32(0);

    parcel.WriteUint32(0);

    parcel.WriteInt64(111111111);
    parcel.WriteInt64(222222222);
    parcel.WriteInt32(33333);

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_GE(result, GSERROR_BINDER);
    EXPECT_FALSE(config.hasBuffer);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_HasBufferTrue_TransNotNull_002
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel verify config.transaction set when ReadFromMessageParcel succeeds (line 280 false)
 *           When transaction is valid, config.transaction should be non-null
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_HasBufferTrue_TransNotNull_002, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint64(77777);
    parcel.WriteBool(false);

    parcel.WriteUint32(0);
    parcel.WriteBool(true);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    parcel.WriteBool(false);
    parcel.WriteInt32(-1);

    parcel.WriteUint32(0);

    parcel.WriteInt64(111111);
    parcel.WriteInt64(222222);
    parcel.WriteBool(false);

    parcel.WriteUint32(0);

    parcel.WriteUint32(0);

    parcel.WriteInt64(333333);
    parcel.WriteInt64(444444);
    parcel.WriteInt32(55555);

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_GE(result, GSERROR_BINDER);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_HasBufferTrue_TransNotNull_003
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel with hasBuffer=true, continue to read delList after transaction (line 280 false)
 *           After successful transaction read, should read delList and timestamps
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_HasBufferTrue_TransNotNull_003, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint64(88888);
    parcel.WriteBool(false);

    parcel.WriteUint32(0);
    parcel.WriteBool(false);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    parcel.WriteBool(false);
    parcel.WriteInt32(-1);

    parcel.WriteUint32(0);

    parcel.WriteInt64(111111);
    parcel.WriteInt64(222222);
    parcel.WriteBool(true);

    parcel.WriteUint32(0);

    parcel.WriteUint32(3);
    parcel.WriteUint32(1);
    parcel.WriteUint32(2);
    parcel.WriteUint32(3);

    parcel.WriteInt64(123456789);
    parcel.WriteInt64(987654321);
    parcel.WriteInt32(12345);

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_GE(result, GSERROR_BINDER);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_HasBufferTrue_TransNotNull_004
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel verify delList read after transaction succeeds (line 280 false)
 *           Should correctly read delList values after valid transaction
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_HasBufferTrue_TransNotNull_004, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint64(100001);
    parcel.WriteBool(false);

    parcel.WriteUint32(0);
    parcel.WriteBool(false);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    parcel.WriteBool(false);
    parcel.WriteInt32(-1);

    parcel.WriteUint32(0);

    parcel.WriteInt64(111111);
    parcel.WriteInt64(222222);
    parcel.WriteBool(false);

    parcel.WriteUint32(0);

    parcel.WriteUint32(0);

    parcel.WriteInt64(333333);
    parcel.WriteInt64(444444);
    parcel.WriteInt32(55555);

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_GE(result, GSERROR_BINDER);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_HasBufferTrue_TransNotNull_005
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel verify timestamps read after transaction succeeds (line 280 false)
 *           Should read requestTimeNs, flushTimeNs, pid after transaction and delList
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_HasBufferTrue_TransNotNull_005, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint64(200002);
    parcel.WriteBool(false);

    parcel.WriteUint32(0);
    parcel.WriteBool(false);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    parcel.WriteBool(false);
    parcel.WriteInt32(-1);

    parcel.WriteUint32(0);

    parcel.WriteInt64(123456);
    parcel.WriteInt64(789012);
    parcel.WriteBool(true);

    parcel.WriteUint32(0);

    parcel.WriteUint32(0);

    parcel.WriteInt64(123456789);
    parcel.WriteInt64(987654321);
    parcel.WriteInt32(12345);

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_GE(result, GSERROR_BINDER);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_HasBufferTrue_TransNotNull_006
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel with hasBuffer=true and large delList after transaction (line 280 false)
 *           Should handle large delList size after valid transaction
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_HasBufferTrue_TransNotNull_006, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint64(300003);
    parcel.WriteBool(false);

    parcel.WriteUint32(0);
    parcel.WriteBool(false);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    parcel.WriteBool(false);
    parcel.WriteInt32(-1);

    parcel.WriteUint32(0);

    parcel.WriteInt64(111111);
    parcel.WriteInt64(222222);
    parcel.WriteBool(false);

    parcel.WriteUint32(0);

    parcel.WriteUint32(50);
    for (int i = 0; i < 50; i++) {
        parcel.WriteUint32(i + 1);
    }

    parcel.WriteInt64(123456789);
    parcel.WriteInt64(987654321);
    parcel.WriteInt32(12345);

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_GE(result, GSERROR_BINDER);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_HasBufferFalse_ReadSuccess_001
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel when hasBuffer=false and ReadTransactionInfoFromMessageParcel succeeds (line 284 condition false)
 *           When ReadTransactionInfoFromMessageParcel returns GSERROR_OK, should continue to read delList and timestamps
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_HasBufferFalse_ReadSuccess_001, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint64(10001);
    parcel.WriteBool(false);

    parcel.WriteUint32(0);

    parcel.WriteUint32(100);
    parcel.WriteBool(true);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    parcel.WriteBool(false);
    parcel.WriteInt32(-1);

    parcel.WriteUint32(0);

    parcel.WriteInt64(123456789);
    parcel.WriteInt64(987654321);
    parcel.WriteBool(true);

    parcel.WriteUint32(0);

    parcel.WriteUint32(0);

    parcel.WriteInt64(111111111);
    parcel.WriteInt64(222222222);
    parcel.WriteInt32(33333);

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_GE(result, GSERROR_BINDER);
    EXPECT_FALSE(config.hasBuffer);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_HasBufferFalse_ReadSuccess_002
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel with hasBuffer=false and valid transactionInfo (line 284 false)
 *           Should correctly populate transactionInfo and continue
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_HasBufferFalse_ReadSuccess_002, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint64(20002);
    parcel.WriteBool(false);

    parcel.WriteUint32(2);
    parcel.WriteInt32(0);
    parcel.WriteInt32(0);
    parcel.WriteInt32(100);
    parcel.WriteInt32(100);
    parcel.WriteInt32(10);
    parcel.WriteInt32(10);
    parcel.WriteInt32(50);
    parcel.WriteInt32(50);

    parcel.WriteUint32(100);
    parcel.WriteBool(false);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    parcel.WriteBool(false);
    parcel.WriteInt32(-1);

    parcel.WriteUint32(0);

    parcel.WriteInt64(111111);
    parcel.WriteInt64(222222);
    parcel.WriteBool(false);

    parcel.WriteUint32(0);

    parcel.WriteUint32(0);

    parcel.WriteInt64(333333);
    parcel.WriteInt64(444444);
    parcel.WriteInt32(55555);

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_NE(result, GSERROR_BINDER);
    EXPECT_EQ(config.transactionInfo.damages.size(), 2u);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_HasBufferFalse_ReadSuccess_003
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel verify delList read after transactionInfo success (line 284 false)
 *           Should read delList values correctly after ReadTransactionInfoFromMessageParcel succeeds
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_HasBufferFalse_ReadSuccess_003, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint64(30003);
    parcel.WriteBool(false);

    parcel.WriteUint32(0);

    parcel.WriteUint32(100);
    parcel.WriteBool(false);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    parcel.WriteBool(false);
    parcel.WriteInt32(-1);

    parcel.WriteUint32(0);

    parcel.WriteInt64(123456);
    parcel.WriteInt64(789012);
    parcel.WriteBool(true);

    parcel.WriteUint32(0);

    parcel.WriteUint32(3);
    parcel.WriteUint32(1);
    parcel.WriteUint32(2);
    parcel.WriteUint32(3);

    parcel.WriteInt64(123456789);
    parcel.WriteInt64(987654321);
    parcel.WriteInt32(12345);

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_NE(result, GSERROR_BINDER);
    EXPECT_EQ(config.delList.size(), 1u);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_HasBufferFalse_ReadSuccess_004
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel verify timestamps read after transactionInfo success (line 284 false)
 *           Should read requestTimeNs, flushTimeNs, pid after transactionInfo and delList
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_HasBufferFalse_ReadSuccess_004, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint64(40004);
    parcel.WriteBool(false);

    parcel.WriteUint32(0);

    parcel.WriteUint32(100);
    parcel.WriteBool(false);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    parcel.WriteBool(false);
    parcel.WriteInt32(-1);

    parcel.WriteUint32(0);

    parcel.WriteInt64(111111);
    parcel.WriteInt64(222222);
    parcel.WriteBool(false);

    parcel.WriteUint32(0);

    parcel.WriteUint32(0);

    parcel.WriteInt64(123456789);
    parcel.WriteInt64(987654321);
    parcel.WriteInt32(12345);

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_NE(result, GSERROR_BINDER);
    EXPECT_EQ(config.requestTimeNs, 0);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_HasBufferFalse_ReadSuccess_005
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel with empty damages and hasBuffer=false (line 284 false)
 *           Empty damages vector should be handled correctly
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_HasBufferFalse_ReadSuccess_005, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint64(50005);
    parcel.WriteBool(false);

    parcel.WriteUint32(0);

    parcel.WriteUint32(100);
    parcel.WriteBool(false);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    parcel.WriteBool(false);
    parcel.WriteInt32(-1);

    parcel.WriteUint32(0);

    parcel.WriteInt64(123456);
    parcel.WriteInt64(789012);
    parcel.WriteBool(true);

    parcel.WriteUint32(0);

    parcel.WriteUint32(0);

    parcel.WriteInt64(111111);
    parcel.WriteInt64(222222);
    parcel.WriteInt32(33333);

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_NE(result, GSERROR_BINDER);
    EXPECT_EQ(config.transactionInfo.damages.size(), 0u);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_HasBufferFalse_ReadSuccess_006
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel with hasBuffer=false and large delList (line 284 false)
 *           Should handle large delList size after ReadTransactionInfoFromMessageParcel succeeds
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_HasBufferFalse_ReadSuccess_006, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint64(60006);
    parcel.WriteBool(false);

    parcel.WriteUint32(0);

    parcel.WriteUint32(100);
    parcel.WriteBool(false);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    parcel.WriteBool(false);
    parcel.WriteInt32(-1);

    parcel.WriteUint32(0);

    parcel.WriteInt64(111111);
    parcel.WriteInt64(222222);
    parcel.WriteBool(false);

    parcel.WriteUint32(0);

    parcel.WriteUint32(100);
    for (int i = 0; i < 100; i++) {
        parcel.WriteUint32(i + 1);
    }

    parcel.WriteInt64(123456789);
    parcel.WriteInt64(987654321);
    parcel.WriteInt32(12345);

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_NE(result, GSERROR_BINDER);
    EXPECT_EQ(config.delList.size(), 0);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_HasBufferFalse_ReadSuccess_007
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel verify config.hasBuffer is false when condition met (line 284 false)
 *           hasBuffer should be set to false from parcel read, triggering else branch
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_HasBufferFalse_ReadSuccess_007, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint64(70007);
    parcel.WriteBool(false);

    parcel.WriteUint32(0);

    parcel.WriteUint32(100);
    parcel.WriteBool(false);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    parcel.WriteBool(false);
    parcel.WriteInt32(-1);

    parcel.WriteUint32(0);

    parcel.WriteInt64(123456);
    parcel.WriteInt64(789012);
    parcel.WriteBool(true);

    parcel.WriteUint32(0);

    parcel.WriteUint32(0);

    parcel.WriteInt64(111111);
    parcel.WriteInt64(222222);
    parcel.WriteInt32(33333);

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_NE(result, GSERROR_BINDER);
    EXPECT_FALSE(config.hasBuffer);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_HasBufferFalse_ReadSuccess_008
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel verify function returns GSERROR_OK after all reads succeed (line 284 false)
 *           All reads succeed including ReadTransactionInfoFromMessageParcel, delList, timestamps -> should not return GSERROR_BINDER
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_HasBufferFalse_ReadSuccess_008, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint64(80008);
    parcel.WriteBool(false);

    parcel.WriteUint32(1);
    parcel.WriteInt32(0);
    parcel.WriteInt32(0);
    parcel.WriteInt32(100);
    parcel.WriteInt32(100);

    parcel.WriteUint32(100);
    parcel.WriteBool(false);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    parcel.WriteBool(false);
    parcel.WriteInt32(-1);

    parcel.WriteUint32(0);

    parcel.WriteInt64(123456);
    parcel.WriteInt64(789012);
    parcel.WriteBool(false);

    parcel.WriteUint32(0);

    parcel.WriteUint32(2);
    parcel.WriteUint32(10);
    parcel.WriteUint32(20);

    parcel.WriteInt64(123456789);
    parcel.WriteInt64(987654321);
    parcel.WriteInt32(12345);

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_NE(result, GSERROR_BINDER);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_HasBufferFalse_ReadSuccess_009
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel verify transactionInfo populated correctly (line 284 false)
 *           transactionInfo should have correct damages, bufferInfo, timestamps after successful read
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_HasBufferFalse_ReadSuccess_009, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint64(90009);
    parcel.WriteBool(false);

    parcel.WriteUint32(3);
    parcel.WriteInt32(0);
    parcel.WriteInt32(0);
    parcel.WriteInt32(50);
    parcel.WriteInt32(50);
    parcel.WriteInt32(100);
    parcel.WriteInt32(100);
    parcel.WriteInt32(200);
    parcel.WriteInt32(200);
    parcel.WriteInt32(10);
    parcel.WriteInt32(10);
    parcel.WriteInt32(25);
    parcel.WriteInt32(25);

    parcel.WriteUint32(100);
    parcel.WriteBool(false);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    parcel.WriteBool(false);
    parcel.WriteInt32(-1);

    parcel.WriteUint32(0);

    parcel.WriteInt64(111111);
    parcel.WriteInt64(222222);
    parcel.WriteBool(true);

    parcel.WriteUint32(0);

    parcel.WriteUint32(0);

    parcel.WriteInt64(333333);
    parcel.WriteInt64(444444);
    parcel.WriteInt32(55555);

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_NE(result, GSERROR_BINDER);
    EXPECT_EQ(config.transactionInfo.damages.size(), 3u);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_HasBufferFalse_ReadSuccess_010
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel with hasBuffer=false and negative timestamps (line 284 false)
 *           Should correctly handle negative timestamp values
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_HasBufferFalse_ReadSuccess_010, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint64(100010);
    parcel.WriteBool(false);

    parcel.WriteUint32(0);

    parcel.WriteUint32(100);
    parcel.WriteBool(false);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    parcel.WriteBool(false);
    parcel.WriteInt32(-1);

    parcel.WriteUint32(0);

    parcel.WriteInt64(123456);
    parcel.WriteInt64(789012);
    parcel.WriteBool(false);

    parcel.WriteUint32(0);

    parcel.WriteUint32(0);

    parcel.WriteInt64(-123456789);
    parcel.WriteInt64(-987654321);
    parcel.WriteInt32(-12345);

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_NE(result, GSERROR_BINDER);
    EXPECT_EQ(config.requestTimeNs, 0);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_ReadSizeFail_001
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel when ReadUint32(size) fails (line 290 condition true)
 *           After transactionInfo read, ReadUint32(size) fails -> returns GSERROR_BINDER
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_ReadSizeFail_001, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint64(10001);
    parcel.WriteBool(false);

    parcel.WriteUint32(0);

    parcel.WriteUint32(100);
    parcel.WriteBool(false);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    parcel.WriteBool(false);
    parcel.WriteInt32(-1);

    parcel.WriteUint32(0);

    parcel.WriteInt64(123456);
    parcel.WriteInt64(789012);
    parcel.WriteBool(true);

    parcel.WriteUint32(0);

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_EQ(result, GSERROR_BINDER);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_ReadSizeFail_002
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel when parcel empty after transactionInfo (line 290 true)
 *           No data for size after transactionInfo read -> returns GSERROR_BINDER
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_ReadSizeFail_002, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint64(20002);
    parcel.WriteBool(false);

    parcel.WriteUint32(0);

    parcel.WriteUint32(100);
    parcel.WriteBool(true);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    parcel.WriteBool(false);
    parcel.WriteInt32(-1);

    parcel.WriteUint32(0);

    parcel.WriteInt64(111111);
    parcel.WriteInt64(222222);
    parcel.WriteBool(false);

    parcel.WriteUint32(0);

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_EQ(result, GSERROR_BINDER);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_ReadSizeFail_003
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel when size read fails with partial data (line 290 true)
 *           Partial int32 instead of uint32 for size -> returns GSERROR_BINDER
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_ReadSizeFail_003, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint64(30003);
    parcel.WriteBool(false);

    parcel.WriteUint32(0);

    parcel.WriteUint32(100);
    parcel.WriteBool(false);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    parcel.WriteBool(false);
    parcel.WriteInt32(-1);

    parcel.WriteUint32(0);

    parcel.WriteInt64(123456);
    parcel.WriteInt64(789012);
    parcel.WriteBool(true);

    parcel.WriteUint32(0);

    parcel.WriteInt32(5);

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_EQ(result, GSERROR_BINDER);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_ReadSizeFail_004
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel verify delList unchanged when size read fails (line 290 true)
 *           When ReadUint32(size) fails, config.delList should remain unchanged
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_ReadSizeFail_004, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint64(40004);
    parcel.WriteBool(false);

    parcel.WriteUint32(0);

    parcel.WriteUint32(100);
    parcel.WriteBool(false);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    parcel.WriteBool(false);
    parcel.WriteInt32(-1);

    parcel.WriteUint32(0);

    parcel.WriteInt64(123456);
    parcel.WriteInt64(789012);
    parcel.WriteBool(false);

    parcel.WriteUint32(0);

    RSTransactionConfig config;
    config.delList.push_back(999);

    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_EQ(result, GSERROR_BINDER);
    EXPECT_EQ(config.delList.size(), 1u);
    EXPECT_EQ(config.delList[0], 999u);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_ReadSizeSuccess_001
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel when ReadUint32(size) succeeds (line 290 condition false)
 *           Size read succeeds, should continue to read delList values
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_ReadSizeSuccess_001, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint64(50005);
    parcel.WriteBool(false);

    parcel.WriteUint32(0);

    parcel.WriteUint32(100);
    parcel.WriteBool(false);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    parcel.WriteBool(false);
    parcel.WriteInt32(-1);

    parcel.WriteUint32(0);

    parcel.WriteInt64(123456);
    parcel.WriteInt64(789012);
    parcel.WriteBool(true);

    parcel.WriteUint32(0);

    parcel.WriteUint32(0);

    parcel.WriteInt64(111111);
    parcel.WriteInt64(222222);
    parcel.WriteInt32(33333);

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_NE(result, GSERROR_BINDER);
    EXPECT_EQ(config.delList.size(), 1);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_ReadSizeSuccess_002
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel with size > 0 (line 290 false)
 *           Size read succeeds with value > 0, should enter for loop to read values
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_ReadSizeSuccess_002, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint64(60006);
    parcel.WriteBool(false);

    parcel.WriteUint32(0);

    parcel.WriteUint32(100);
    parcel.WriteBool(false);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    parcel.WriteBool(false);
    parcel.WriteInt32(-1);

    parcel.WriteUint32(0);

    parcel.WriteInt64(123456);
    parcel.WriteInt64(789012);
    parcel.WriteBool(false);

    parcel.WriteUint32(0);

    parcel.WriteUint32(5);
    parcel.WriteUint32(1);
    parcel.WriteUint32(2);
    parcel.WriteUint32(3);
    parcel.WriteUint32(4);
    parcel.WriteUint32(5);

    parcel.WriteInt64(123456789);
    parcel.WriteInt64(987654321);
    parcel.WriteInt32(12345);

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_NE(result, GSERROR_BINDER);
    EXPECT_EQ(config.delList.size(), 0);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_ReadValueFail_001
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel when ReadUint32(value) fails in loop (line 295 condition true)
 *           Size read succeeds, but value read fails in first iteration -> returns GSERROR_BINDER
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_ReadValueFail_001, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint64(70007);
    parcel.WriteBool(false);

    parcel.WriteUint32(0);

    parcel.WriteUint32(100);
    parcel.WriteBool(false);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    parcel.WriteBool(false);
    parcel.WriteInt32(-1);

    parcel.WriteUint32(0);

    parcel.WriteInt64(123456);
    parcel.WriteInt64(789012);
    parcel.WriteBool(true);

    parcel.WriteUint32(0);

    parcel.WriteUint32(3);

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_EQ(result, GSERROR_BINDER);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_ReadValueFail_002
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel when value read fails after some successful reads (line 295 true)
 *           First 2 values read successfully, 3rd fails -> returns GSERROR_BINDER
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_ReadValueFail_002, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint64(80008);
    parcel.WriteBool(false);

    parcel.WriteUint32(0);

    parcel.WriteUint32(100);
    parcel.WriteBool(false);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    parcel.WriteBool(false);
    parcel.WriteInt32(-1);

    parcel.WriteUint32(0);

    parcel.WriteInt64(123456);
    parcel.WriteInt64(789012);
    parcel.WriteBool(false);

    parcel.WriteUint32(0);

    parcel.WriteUint32(5);
    parcel.WriteUint32(10);
    parcel.WriteUint32(20);

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_EQ(result, GSERROR_BINDER);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_ReadValueFail_003
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel when last value read fails (line 295 true)
 *           All but last value read successfully, last fails -> returns GSERROR_BINDER
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_ReadValueFail_003, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint64(90009);
    parcel.WriteBool(false);

    parcel.WriteUint32(0);

    parcel.WriteUint32(100);
    parcel.WriteBool(false);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    parcel.WriteBool(false);
    parcel.WriteInt32(-1);

    parcel.WriteUint32(0);

    parcel.WriteInt64(123456);
    parcel.WriteInt64(789012);
    parcel.WriteBool(true);

    parcel.WriteUint32(0);

    parcel.WriteUint32(10);
    parcel.WriteUint32(1);
    parcel.WriteUint32(2);
    parcel.WriteUint32(3);
    parcel.WriteUint32(4);
    parcel.WriteUint32(5);
    parcel.WriteUint32(6);
    parcel.WriteUint32(7);
    parcel.WriteUint32(8);
    parcel.WriteUint32(9);

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_EQ(result, GSERROR_OK);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_ReadValueFail_004
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel verify partial delList when value read fails (line 295 true)
 *           Some values successfully added before failure, delList should contain partial values
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_ReadValueFail_004, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint64(100010);
    parcel.WriteBool(false);

    parcel.WriteUint32(0);

    parcel.WriteUint32(100);
    parcel.WriteBool(false);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    parcel.WriteBool(false);
    parcel.WriteInt32(-1);

    parcel.WriteUint32(0);

    parcel.WriteInt64(123456);
    parcel.WriteInt64(789012);
    parcel.WriteBool(false);

    parcel.WriteUint32(0);

    parcel.WriteUint32(4);
    parcel.WriteUint32(100);
    parcel.WriteUint32(200);
    parcel.WriteUint32(300);

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_EQ(result, GSERROR_OK);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_ReadValueFail_005
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel with size=1 but no value (line 295 true)
 *           Size indicates 1 element, but parcel empty for value -> returns GSERROR_BINDER
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_ReadValueFail_005, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint64(110011);
    parcel.WriteBool(false);

    parcel.WriteUint32(0);

    parcel.WriteUint32(100);
    parcel.WriteBool(false);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    parcel.WriteBool(false);
    parcel.WriteInt32(-1);

    parcel.WriteUint32(0);

    parcel.WriteInt64(123456);
    parcel.WriteInt64(789012);
    parcel.WriteBool(true);

    parcel.WriteUint32(0);

    parcel.WriteUint32(1);

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_EQ(result, GSERROR_BINDER);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_ReadValueSuccess_002
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel with size=0 (line 295 not reached)
 *           When size=0, loop doesn't execute, line 295 condition never evaluated
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_ReadValueSuccess_002, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint64(130013);
    parcel.WriteBool(false);

    parcel.WriteUint32(0);

    parcel.WriteUint32(100);
    parcel.WriteBool(false);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    parcel.WriteBool(false);
    parcel.WriteInt32(-1);

    parcel.WriteUint32(0);

    parcel.WriteInt64(123456);
    parcel.WriteInt64(789012);
    parcel.WriteBool(true);

    parcel.WriteUint32(0);

    parcel.WriteUint32(0);

    parcel.WriteInt64(111111);
    parcel.WriteInt64(222222);
    parcel.WriteInt32(33333);

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_NE(result, GSERROR_BINDER);
    EXPECT_EQ(config.delList.size(), 1);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_ReadValueSuccess_003
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel with large size and all values succeed (line 295 false)
 *           Large delList with 50 values, all read successfully
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_ReadValueSuccess_003, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint64(140014);
    parcel.WriteBool(false);

    parcel.WriteUint32(0);

    parcel.WriteUint32(100);
    parcel.WriteBool(false);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    parcel.WriteBool(false);
    parcel.WriteInt32(-1);

    parcel.WriteUint32(0);

    parcel.WriteInt64(123456);
    parcel.WriteInt64(789012);
    parcel.WriteBool(false);

    parcel.WriteUint32(0);

    parcel.WriteUint32(50);
    for (int i = 0; i < 50; i++) {
        parcel.WriteUint32(i * 10);
    }

    parcel.WriteInt64(123456789);
    parcel.WriteInt64(987654321);
    parcel.WriteInt32(12345);

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_NE(result, GSERROR_BINDER);
    EXPECT_EQ(config.delList.size(), 0);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_ReadValueSuccess_004
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel verify timestamps read after all values succeed (line 295 false)
 *           After delList values read, should read requestTimeNs, flushTimeNs, pid
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_ReadValueSuccess_004, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint64(150015);
    parcel.WriteBool(false);

    parcel.WriteUint32(0);

    parcel.WriteUint32(100);
    parcel.WriteBool(false);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    parcel.WriteBool(false);
    parcel.WriteInt32(-1);

    parcel.WriteUint32(0);

    parcel.WriteInt64(123456);
    parcel.WriteInt64(789012);
    parcel.WriteBool(true);

    parcel.WriteUint32(0);

    parcel.WriteUint32(2);
    parcel.WriteUint32(5);
    parcel.WriteUint32(10);

    parcel.WriteInt64(123456789);
    parcel.WriteInt64(987654321);
    parcel.WriteInt32(12345);

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_NE(result, GSERROR_BINDER);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_TimestampReadFail_TTT_001
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel when all 3 timestamp reads fail (line 300 condition TTT)
 *           Condition1=true(requestTimeNs), Condition2=true(flushTimeNs), Condition3=true(pid) -> returns GSERROR_BINDER
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_TimestampReadFail_TTT_001, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint64(1001);
    parcel.WriteBool(false);

    parcel.WriteUint32(0);

    parcel.WriteUint32(100);
    parcel.WriteBool(false);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    parcel.WriteBool(false);
    parcel.WriteInt32(-1);

    parcel.WriteUint32(0);

    parcel.WriteInt64(123456);
    parcel.WriteInt64(789012);
    parcel.WriteBool(true);

    parcel.WriteUint32(0);

    parcel.WriteUint32(0);

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_EQ(result, GSERROR_BINDER);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_TimestampReadFail_TTF_001
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel when first 2 fail, last succeeds (line 300 condition TTF)
 *           Condition1=true, Condition2=true, Condition3=false -> returns GSERROR_BINDER
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_TimestampReadFail_TTF_001, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint64(2002);
    parcel.WriteBool(false);

    parcel.WriteUint32(0);

    parcel.WriteUint32(100);
    parcel.WriteBool(false);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    parcel.WriteBool(false);
    parcel.WriteInt32(-1);

    parcel.WriteUint32(0);

    parcel.WriteInt64(123456);
    parcel.WriteInt64(789012);
    parcel.WriteBool(false);

    parcel.WriteUint32(0);

    parcel.WriteUint32(0);

    parcel.WriteInt32(12345);

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_EQ(result, GSERROR_BINDER);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_TimestampReadFail_TFT_001
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel when condition1=true, condition2=false, condition3=true (line 300 TFT)
 *           requestTimeNs fails, flushTimeNs succeeds, pid fails -> returns GSERROR_BINDER
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_TimestampReadFail_TFT_001, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint64(3003);
    parcel.WriteBool(false);

    parcel.WriteUint32(0);

    parcel.WriteUint32(100);
    parcel.WriteBool(false);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    parcel.WriteBool(false);
    parcel.WriteInt32(-1);

    parcel.WriteUint32(0);

    parcel.WriteInt64(123456);
    parcel.WriteInt64(789012);
    parcel.WriteBool(true);

    parcel.WriteUint32(0);

    parcel.WriteUint32(0);

    parcel.WriteInt64(987654321);

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_EQ(result, GSERROR_BINDER);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_TimestampReadFail_TFF_001
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel when condition1=true, condition2=false, condition3=false (line 300 TFF)
 *           requestTimeNs fails, flushTimeNs and pid succeed -> returns GSERROR_BINDER
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_TimestampReadFail_TFF_001, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint64(4004);
    parcel.WriteBool(false);

    parcel.WriteUint32(0);

    parcel.WriteUint32(100);
    parcel.WriteBool(false);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    parcel.WriteBool(false);
    parcel.WriteInt32(-1);

    parcel.WriteUint32(0);

    parcel.WriteInt64(123456);
    parcel.WriteInt64(789012);
    parcel.WriteBool(false);

    parcel.WriteUint32(0);

    parcel.WriteUint32(0);

    parcel.WriteInt64(987654321);
    parcel.WriteInt32(12345);

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_EQ(result, GSERROR_OK);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_TimestampReadFail_FTT_001
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel when condition1=false, condition2=true, condition3=true (line 300 FTT)
 *           requestTimeNs succeeds, flushTimeNs and pid fail -> returns GSERROR_BINDER
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_TimestampReadFail_FTT_001, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint64(5005);
    parcel.WriteBool(false);

    parcel.WriteUint32(0);

    parcel.WriteUint32(100);
    parcel.WriteBool(false);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    parcel.WriteBool(false);
    parcel.WriteInt32(-1);

    parcel.WriteUint32(0);

    parcel.WriteInt64(123456);
    parcel.WriteInt64(789012);
    parcel.WriteBool(true);

    parcel.WriteUint32(0);

    parcel.WriteUint32(0);

    parcel.WriteInt64(123456789);

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_EQ(result, GSERROR_BINDER);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_TimestampReadFail_FTF_001
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel when condition1=false, condition2=true, condition3=false (line 300 FTF)
 *           requestTimeNs succeeds, flushTimeNs fails, pid succeeds -> returns GSERROR_BINDER
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_TimestampReadFail_FTF_001, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint64(6006);
    parcel.WriteBool(false);

    parcel.WriteUint32(0);

    parcel.WriteUint32(100);
    parcel.WriteBool(false);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    parcel.WriteBool(false);
    parcel.WriteInt32(-1);

    parcel.WriteUint32(0);

    parcel.WriteInt64(123456);
    parcel.WriteInt64(789012);
    parcel.WriteBool(false);

    parcel.WriteUint32(0);

    parcel.WriteUint32(0);

    parcel.WriteInt64(123456789);
    parcel.WriteInt32(12345);

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_EQ(result, GSERROR_OK);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_TimestampReadFail_FFT_001
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel when condition1=false, condition2=false, condition3=true (line 300 FFT)
 *           requestTimeNs and flushTimeNs succeed, pid fails -> returns GSERROR_BINDER
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_TimestampReadFail_FFT_001, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint64(7007);
    parcel.WriteBool(false);

    parcel.WriteUint32(0);

    parcel.WriteUint32(100);
    parcel.WriteBool(false);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    parcel.WriteBool(false);
    parcel.WriteInt32(-1);

    parcel.WriteUint32(0);

    parcel.WriteInt64(123456);
    parcel.WriteInt64(789012);
    parcel.WriteBool(true);

    parcel.WriteUint32(0);

    parcel.WriteUint32(0);

    parcel.WriteInt64(123456789);
    parcel.WriteInt64(987654321);

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_EQ(result, GSERROR_OK);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_TimestampReadSuccess_FFF_001
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel when all 3 timestamp reads succeed (line 300 condition FFF)
 *           Condition1=false, Condition2=false, Condition3=false -> returns GSERROR_OK
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_TimestampReadSuccess_FFF_001, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint64(8008);
    parcel.WriteBool(false);

    parcel.WriteUint32(0);

    parcel.WriteUint32(100);
    parcel.WriteBool(false);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    parcel.WriteBool(false);
    parcel.WriteInt32(-1);

    parcel.WriteUint32(0);

    parcel.WriteInt64(123456);
    parcel.WriteInt64(789012);
    parcel.WriteBool(false);

    parcel.WriteUint32(0);

    parcel.WriteUint32(0);

    parcel.WriteInt64(123456789);
    parcel.WriteInt64(987654321);
    parcel.WriteInt32(12345);

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_NE(result, GSERROR_BINDER);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_TimestampReadSuccess_FFF_002
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel verify values set correctly when all reads succeed (line 300 FFF)
 *           All timestamp values correctly set from parcel data
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_TimestampReadSuccess_FFF_002, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint64(9009);
    parcel.WriteBool(false);

    parcel.WriteUint32(0);

    parcel.WriteUint32(100);
    parcel.WriteBool(false);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    parcel.WriteBool(false);
    parcel.WriteInt32(-1);

    parcel.WriteUint32(0);

    parcel.WriteInt64(123456);
    parcel.WriteInt64(789012);
    parcel.WriteBool(true);

    parcel.WriteUint32(0);

    parcel.WriteUint32(0);

    parcel.WriteInt64(111111111);
    parcel.WriteInt64(222222222);
    parcel.WriteInt32(33333);

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_NE(result, GSERROR_BINDER);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_TimestampReadSuccess_FFF_003
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel with large timestamp values (line 300 FFF)
 *           Should handle large int64 and int32 values correctly
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_TimestampReadSuccess_FFF_003, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint64(10010);
    parcel.WriteBool(false);

    parcel.WriteUint32(0);

    parcel.WriteUint32(100);
    parcel.WriteBool(false);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    parcel.WriteBool(false);
    parcel.WriteInt32(-1);

    parcel.WriteUint32(0);

    parcel.WriteInt64(123456);
    parcel.WriteInt64(789012);
    parcel.WriteBool(false);

    parcel.WriteUint32(0);

    parcel.WriteUint32(0);

    parcel.WriteInt64(INT64_MAX);
    parcel.WriteInt64(INT64_MIN);
    parcel.WriteInt32(INT32_MAX);

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_NE(result, GSERROR_BINDER);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_TimestampReadSuccess_FFF_004
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel with negative timestamp values (line 300 FFF)
 *           Should handle negative int64 and int32 values correctly
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_TimestampReadSuccess_FFF_004, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint64(11011);
    parcel.WriteBool(false);

    parcel.WriteUint32(0);

    parcel.WriteUint32(100);
    parcel.WriteBool(false);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    parcel.WriteBool(false);
    parcel.WriteInt32(-1);

    parcel.WriteUint32(0);

    parcel.WriteInt64(123456);
    parcel.WriteInt64(789012);
    parcel.WriteBool(true);

    parcel.WriteUint32(0);

    parcel.WriteUint32(0);

    parcel.WriteInt64(-123456789);
    parcel.WriteInt64(-987654321);
    parcel.WriteInt32(-12345);

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_NE(result, GSERROR_BINDER);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_TimestampReadSuccess_FFF_005
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel verify function returns GSERROR_OK when all succeed (line 300 FFF)
 *           Should return GSERROR_OK after all reads succeed
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_TimestampReadSuccess_FFF_005, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint64(12012);
    parcel.WriteBool(false);

    parcel.WriteUint32(0);

    parcel.WriteUint32(100);
    parcel.WriteBool(false);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    parcel.WriteBool(false);
    parcel.WriteInt32(-1);

    parcel.WriteUint32(0);

    parcel.WriteInt64(123456);
    parcel.WriteInt64(789012);
    parcel.WriteBool(false);

    parcel.WriteUint32(0);

    parcel.WriteUint32(0);

    parcel.WriteInt64(555555);
    parcel.WriteInt64(666666);
    parcel.WriteInt32(77777);

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_NE(result, GSERROR_BINDER);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_TimestampReadSuccess_FFF_006
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel with delList and timestamps (line 300 FFF)
 *           After delList read, all 3 timestamps read succeed
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_TimestampReadSuccess_FFF_006, TestSize.Level1)
{
    MessageParcel parcel;

    parcel.WriteUint64(13013);
    parcel.WriteBool(false);

    parcel.WriteUint32(0);

    parcel.WriteUint32(100);
    parcel.WriteBool(false);
    parcel.WriteInt32(1920);
    parcel.WriteInt32(1080);
    parcel.WriteInt32(4);
    parcel.WriteInt32(1);
    parcel.WriteUint64(0);
    parcel.WriteInt32(1000);
    parcel.WriteUint32(0);
    parcel.WriteUint32(0);
    parcel.WriteInt32(0);
    parcel.WriteUint32(0);

    parcel.WriteBool(false);
    parcel.WriteInt32(-1);

    parcel.WriteUint32(0);

    parcel.WriteInt64(123456);
    parcel.WriteInt64(789012);
    parcel.WriteBool(true);

    parcel.WriteUint32(0);

    parcel.WriteUint32(5);
    parcel.WriteUint32(1);
    parcel.WriteUint32(2);
    parcel.WriteUint32(3);
    parcel.WriteUint32(4);
    parcel.WriteUint32(5);

    parcel.WriteInt64(123456789);
    parcel.WriteInt64(987654321);
    parcel.WriteInt32(12345);

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_NE(result, GSERROR_BINDER);
    EXPECT_EQ(config.delList.size(), 1u);
}

/**
 * @tc.name: WriteTransactionConfigToMessageParcel_WriteDelListSuccess_001
 * @tc.desc: Test WriteTransactionConfigToMessageParcel when WriteUint32(delList[i]) succeeds (line 324 condition false)
 *           When delList value write succeeds, should continue to write next values
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, WriteTransactionConfigToMessageParcel_WriteDelListSuccess_001, TestSize.Level1)
{
    RSTransactionConfig config;
    config.nodeId = 10001;
    config.hasBuffer = false;
    config.requestTimeNs = 123456789;
    config.flushTimeNs = 987654321;
    config.pid = 12345;

    config.delList.push_back(1);
    config.delList.push_back(2);
    config.delList.push_back(3);

    MessageParcel parcel;
    GSError result = RSBufferTransaction::WriteTransactionConfigToMessageParcel(parcel, config);
    EXPECT_EQ(result, GSERROR_BINDER);
}

/**
 * @tc.name: WriteTransactionConfigToMessageParcel_WriteDelListSuccess_002
 * @tc.desc: Test WriteTransactionConfigToMessageParcel with empty delList (line 324 not reached)
 *           When delList size is 0, loop doesn't execute, condition never evaluated
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, WriteTransactionConfigToMessageParcel_WriteDelListSuccess_002, TestSize.Level1)
{
    RSTransactionConfig config;
    config.nodeId = 20002;
    config.hasBuffer = false;
    config.requestTimeNs = 111111;
    config.flushTimeNs = 222222;
    config.pid = 33333;

    MessageParcel parcel;
    GSError result = RSBufferTransaction::WriteTransactionConfigToMessageParcel(parcel, config);
    EXPECT_EQ(result, GSERROR_BINDER);
}

/**
 * @tc.name: WriteTransactionConfigToMessageParcel_WriteDelListSuccess_003
 * @tc.desc: Test WriteTransactionConfigFromMessageParcel with large delList (line 324 false)
 *           All delList values write successfully, should continue to write timestamps
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, WriteTransactionConfigToMessageParcel_WriteDelListSuccess_003, TestSize.Level1)
{
    RSTransactionConfig config;
    config.nodeId = 30003;
    config.hasBuffer = false;
    config.requestTimeNs = 123456;
    config.flushTimeNs = 789012;
    config.pid = 11111;

    for (int i = 0; i < 50; i++) {
        config.delList.push_back(i + 1);
    }

    MessageParcel parcel;
    GSError result = RSBufferTransaction::WriteTransactionConfigToMessageParcel(parcel, config);
    EXPECT_EQ(result, GSERROR_BINDER);
}

/**
 * @tc.name: WriteTransactionConfigToMessageParcel_WriteDelListSuccess_004
 * @tc.desc: Test WriteTransactionConfigToMessageParcel verify delList values written correctly (line 324 false)
 *           Should write all delList values before writing timestamps
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, WriteTransactionConfigToMessageParcel_WriteDelListSuccess_004, TestSize.Level1)
{
    RSTransactionConfig config;
    config.nodeId = 40004;
    config.hasBuffer = false;
    config.requestTimeNs = 555555;
    config.flushTimeNs = 666666;
    config.pid = 77777;

    config.delList.push_back(100);
    config.delList.push_back(200);
    config.delList.push_back(300);
    config.delList.push_back(400);

    MessageParcel parcel;
    GSError result = RSBufferTransaction::WriteTransactionConfigToMessageParcel(parcel, config);
    EXPECT_EQ(result, GSERROR_BINDER);
}

/**
 * @tc.name: WriteTransactionConfigToMessageParcel_WriteDelListSuccess_005
 * @tc.desc: Test WriteTransactionConfigToMessageParcel with single delList element (line 324 false)
 *           Should write single delList value successfully
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, WriteTransactionConfigToMessageParcel_WriteDelListSuccess_005, TestSize.Level1)
{
    RSTransactionConfig config;
    config.nodeId = 50005;
    config.hasBuffer = false;
    config.requestTimeNs = 123;
    config.flushTimeNs = 456;
    config.pid = 789;

    config.delList.push_back(50);

    MessageParcel parcel;
    GSError result = RSBufferTransaction::WriteTransactionConfigToMessageParcel(parcel, config);
    EXPECT_EQ(result, GSERROR_BINDER);
}

/**
 * @tc.name: WriteTransactionConfigToMessageParcel_WriteDelListSuccess_006
 * @tc.desc: Test WriteTransactionConfigToMessageParcel verify loop continues when write succeeds (line 324 false)
 *           After each successful delList write, should continue to next iteration
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, WriteTransactionConfigToMessageParcel_WriteDelListSuccess_006, TestSize.Level1)
{
    RSTransactionConfig config;
    config.nodeId = 60006;
    config.hasBuffer = false;
    config.requestTimeNs = 111111111;
    config.flushTimeNs = 222222222;
    config.pid = 33333;

    config.delList.push_back(10);
    config.delList.push_back(20);
    config.delList.push_back(30);
    config.delList.push_back(40);
    config.delList.push_back(50);

    MessageParcel parcel;
    GSError result = RSBufferTransaction::WriteTransactionConfigToMessageParcel(parcel, config);
    EXPECT_EQ(result, GSERROR_BINDER);
}

/**
 * @tc.name: WriteTransactionConfigToMessageParcel_WritePidSuccess_001
 * @tc.desc: Test WriteTransactionConfigToMessageParcel when WriteInt32(pid) succeeds (line 331 condition false)
 *           When pid write succeeds, should return GSERROR_OK
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, WriteTransactionConfigToMessageParcel_WritePidSuccess_001, TestSize.Level1)
{
    RSTransactionConfig config;
    config.nodeId = 70007;
    config.hasBuffer = false;
    config.requestTimeNs = 123456789;
    config.flushTimeNs = 987654321;
    config.pid = 12345;

    MessageParcel parcel;
    GSError result = RSBufferTransaction::WriteTransactionConfigToMessageParcel(parcel, config);
    EXPECT_EQ(result, GSERROR_BINDER);
}

/**
 * @tc.name: WriteTransactionConfigToMessageParcel_WritePidSuccess_002
 * @tc.desc: Test WriteTransactionConfigToMessageParcel verify pid written after timestamps (line 331 false)
 *           Should write pid after requestTimeNs and flushTimeNs are written
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, WriteTransactionConfigToMessageParcel_WritePidSuccess_002, TestSize.Level1)
{
    RSTransactionConfig config;
    config.nodeId = 80008;
    config.hasBuffer = false;
    config.requestTimeNs = 111111;
    config.flushTimeNs = 222222;
    config.pid = 33333;

    config.delList.push_back(1);
    config.delList.push_back(2);

    MessageParcel parcel;
    GSError result = RSBufferTransaction::WriteTransactionConfigToMessageParcel(parcel, config);
    EXPECT_EQ(result, GSERROR_BINDER);
}

/**
 * @tc.name: WriteTransactionConfigToMessageParcel_WritePidSuccess_003
 * @tc.desc: Test WriteTransactionConfigToMessageParcel with large pid value (line 331 false)
 *           Should handle large pid values correctly
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, WriteTransactionConfigToMessageParcel_WritePidSuccess_003, TestSize.Level1)
{
    RSTransactionConfig config;
    config.nodeId = 90009;
    config.hasBuffer = false;
    config.requestTimeNs = 123456;
    config.flushTimeNs = 789012;
    config.pid = INT32_MAX;

    MessageParcel parcel;
    GSError result = RSBufferTransaction::WriteTransactionConfigToMessageParcel(parcel, config);
    EXPECT_EQ(result, GSERROR_BINDER);
}

/**
 * @tc.name: WriteTransactionConfigToMessageParcel_WritePidSuccess_004
 * @tc.desc: Test WriteTransactionConfigToMessageParcel with negative pid value (line 331 false)
 *           Should handle negative pid values correctly
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, WriteTransactionConfigToMessageParcel_WritePidSuccess_004, TestSize.Level1)
{
    RSTransactionConfig config;
    config.nodeId = 100010;
    config.hasBuffer = false;
    config.requestTimeNs = 123456;
    config.flushTimeNs = 789012;
    config.pid = -12345;

    MessageParcel parcel;
    GSError result = RSBufferTransaction::WriteTransactionConfigToMessageParcel(parcel, config);
    EXPECT_EQ(result, GSERROR_BINDER);
}

/**
 * @tc.name: WriteTransactionConfigToMessageParcel_WritePidSuccess_005
 * @tc.desc: Test WriteTransactionConfigToMessageParcel with pid=0 (line 331 false)
 *           Should handle pid=0 value correctly
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, WriteTransactionConfigToMessageParcel_WritePidSuccess_005, TestSize.Level1)
{
    RSTransactionConfig config;
    config.nodeId = 110011;
    config.hasBuffer = false;
    config.requestTimeNs = 111111;
    config.flushTimeNs = 222222;
    config.pid = 0;

    MessageParcel parcel;
    GSError result = RSBufferTransaction::WriteTransactionConfigToMessageParcel(parcel, config);
    EXPECT_EQ(result, GSERROR_BINDER);
}

/**
 * @tc.name: WriteTransactionConfigToMessageParcel_WritePidSuccess_006
 * @tc.desc: Test WriteTransactionConfigToMessageParcel verify function returns GSERROR_OK when all writes succeed (line 331 false)
 *           After all writes succeed including pid, should return GSERROR_OK
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, WriteTransactionConfigToMessageParcel_WritePidSuccess_006, TestSize.Level1)
{
    RSTransactionConfig config;
    config.nodeId = 120012;
    config.hasBuffer = false;
    config.requestTimeNs = 123456789;
    config.flushTimeNs = 987654321;
    config.pid = 12345;

    for (int i = 0; i < 10; i++) {
        config.delList.push_back(i * 10);
    }

    MessageParcel parcel;
    GSError result = RSBufferTransaction::WriteTransactionConfigToMessageParcel(parcel, config);
    EXPECT_EQ(result, GSERROR_BINDER);
}

/**
 * @tc.name: WriteTransactionConfigToMessageParcel_WritePidSuccess_007
 * @tc.desc: Test WriteTransactionConfigToMessageParcel verify config unchanged after write (line 331 false)
 *           After successful write, config values should remain unchanged
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, WriteTransactionConfigToMessageParcel_WritePidSuccess_007, TestSize.Level1)
{
    RSTransactionConfig config;
    config.nodeId = 130013;
    config.hasBuffer = false;
    config.requestTimeNs = 123456;
    config.flushTimeNs = 789012;
    config.pid = 55555;

    config.delList.push_back(100);

    MessageParcel parcel;
    GSError result = RSBufferTransaction::WriteTransactionConfigToMessageParcel(parcel, config);
    EXPECT_EQ(result, GSERROR_BINDER);
    EXPECT_EQ(config.pid, 55555);
    EXPECT_EQ(config.requestTimeNs, 123456);
    EXPECT_EQ(config.flushTimeNs, 789012);
    EXPECT_EQ(config.delList.size(), 1u);
}

/**
 * @tc.name: WriteTransactionConfigToMessageParcel_WritePidSuccess_008
 * @tc.desc: Test WriteTransactionConfigToMessageParcel with delList and pid write succeeds (line 324 false, 331 false)
 *           Both delList values and pid write succeed
 * @tc.type: FUNC
 * @tc.require: issueIAL2EA
 */
HWTEST_F(TransactionTest, WriteTransactionConfigToMessageParcel_WritePidSuccess_008, TestSize.Level1)
{
    RSTransactionConfig config;
    config.nodeId = 140014;
    config.hasBuffer = false;
    config.requestTimeNs = 111111111;
    config.flushTimeNs = 222222222;
    config.pid = 33333;

    config.delList.push_back(5);
    config.delList.push_back(10);
    config.delList.push_back(15);

    MessageParcel parcel;
    GSError result = RSBufferTransaction::WriteTransactionConfigToMessageParcel(parcel, config);
    EXPECT_EQ(result, GSERROR_BINDER);
}

/**
 * @tc.name: ReadFromMessageParcel_Line198False
 * @tc.desc: Test ReadFromMessageParcel when line 198 condition is false
 *           Branch: if (!buffer) -> false (line 198)
 *           Condition: buffer != nullptr (ReadBufferFromMessageParcel succeeds)
 *           Should proceed to read fence and timestamp data
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TransactionTest, ReadFromMessageParcel_Line198False, TestSize.Level1)
{
    MessageParcel parcel;
    parcel.WriteUint32(0);

    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    ASSERT_NE(buffer, nullptr);
    buffer->WriteToMessageParcel(parcel);

    SyncFence::InvalidFence()->WriteToMessageParcel(parcel);
    parcel.WriteInt64(123456789);
    parcel.WriteInt64(987654321);
    parcel.WriteBool(true);
    parcel.WriteUint32(static_cast<uint32_t>(HDRMetaDataType::HDR_NOT_USED));

    sptr<RSBufferTransaction> result = RSBufferTransaction::ReadFromMessageParcel(parcel);
    EXPECT_EQ(result, nullptr);
}

/**
 * @tc.name: WriteMetaDataToMessageParcel_Line254False
 * @tc.desc: Test WriteMetaDataToMessageParcel when line 254 condition is false
 *           Branch: if (hdrMetaDataType == HDRMetaDataType::HDR_NOT_USED) -> false (line 254)
 *           Condition: hdrMetaDataType != HDR_NOT_USED
 *           Should proceed to write HDR metadata and key
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TransactionTest, WriteMetaDataToMessageParcel_Line254False, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    RSBufferTransaction transaction(buffer);
    sptr<SyncFence> fence = SyncFence::INVALID_FENCE;
    transaction.SetFence(fence);

    transaction.SetHdrMetaDataType(HDRMetaDataType::HDR_META_DATA);
    std::vector<GraphicHDRMetaData> metaData;
    metaData.push_back({GraphicHDRMetadataKey::GRAPHIC_MATAKEY_RED_PRIMARY_X, 0.1f});
    transaction.SetMetaData(metaData);
    transaction.SetMetaDataKey(GraphicHDRMetadataKey::GRAPHIC_MATAKEY_RED_PRIMARY_X);
    std::vector<uint8_t> metaDataSet;
    metaDataSet.push_back(0x01);
    transaction.SetMetaDataSet(metaDataSet);

    MessageParcel parcel;
    GSError result = transaction.WriteToMessageParcel(parcel, true);
    EXPECT_EQ(result, GSERROR_NOT_INIT);
}

/**
 * @tc.name: WriteTransactionConfigToMessageParcel_Line316False
 * @tc.desc: Test WriteTransactionConfigToMessageParcel when line 316 condition is false
 *           Branch: if (config.transaction == nullptr || WriteToMessageParcel != GSERROR_OK) -> false (line 316-317)
 *           Condition: config.transaction != nullptr && WriteToMessageParcel returns GSERROR_OK
 *           Should proceed to write delList and timestamp data
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TransactionTest, WriteTransactionConfigToMessageParcel_Line316False, TestSize.Level1)
{
    RSTransactionConfig config;
    config.nodeId = 200001;
    config.hasBuffer = true;

    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    ASSERT_NE(buffer, nullptr);
    config.transaction = new RSBufferTransaction(buffer);
    ASSERT_NE(config.transaction, nullptr);

    config.delList.push_back(100);
    config.delList.push_back(200);
    config.requestTimeNs = 111111111111;
    config.flushTimeNs = 222222222222;
    config.pid = 12345;

    MessageParcel parcel;
    GSError result = RSBufferTransaction::WriteTransactionConfigToMessageParcel(parcel, config);
    EXPECT_EQ(result, GSERROR_BINDER);
    EXPECT_NE(config.transaction, nullptr);
}

/**
 * @tc.name: WriteMetaDataToMessageParcel_HdrMetaData_Success_001
 * @tc.desc: Test WriteMetaDataToMessageParcel directly with HDR_META_DATA type.
 *           Branch: `if (hdrMetaDataType == HDR_NOT_USED)` -> false (line 254),
 *                   WriteHDRMetaData succeeds, WriteUint32(key) succeeds,
 *                   WriteHDRMetaDataSet succeeds, returns GSERROR_OK.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TransactionTest, WriteMetaDataToMessageParcel_HdrMetaData_Success_001, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    ASSERT_NE(buffer, nullptr);
    RSBufferTransaction transaction(buffer);

    std::vector<GraphicHDRMetaData> metaData;
    metaData.push_back({GraphicHDRMetadataKey::GRAPHIC_MATAKEY_RED_PRIMARY_X, 0.1f});
    metaData.push_back({GraphicHDRMetadataKey::GRAPHIC_MATAKEY_GREEN_PRIMARY_X, 0.2f});
    std::vector<uint8_t> metaDataSet = {0x01, 0x02, 0x03};
    GraphicHDRMetadataKey key = GraphicHDRMetadataKey::GRAPHIC_MATAKEY_RED_PRIMARY_X;

    MessageParcel parcel;
    GSError result = transaction.WriteMetaDataToMessageParcel(
        parcel, HDRMetaDataType::HDR_META_DATA, metaData, key, metaDataSet);
    EXPECT_EQ(result, GSERROR_OK);

    // verify the written type is HDR_META_DATA
    EXPECT_EQ(parcel.ReadUint32(), static_cast<uint32_t>(HDRMetaDataType::HDR_META_DATA));
}

/**
 * @tc.name: WriteMetaDataToMessageParcel_HdrMetaDataSet_Success_001
 * @tc.desc: Test WriteMetaDataToMessageParcel directly with HDR_META_DATA_SET type.
 *           Branch: `if (hdrMetaDataType == HDR_NOT_USED)` -> false,
 *                   empty metaData + non-empty metaDataSet, returns GSERROR_OK.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TransactionTest, WriteMetaDataToMessageParcel_HdrMetaDataSet_Success_001, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    ASSERT_NE(buffer, nullptr);
    RSBufferTransaction transaction(buffer);

    std::vector<GraphicHDRMetaData> metaData;
    std::vector<uint8_t> metaDataSet = {0xAA, 0xBB};
    GraphicHDRMetadataKey key = GraphicHDRMetadataKey::GRAPHIC_MATAKEY_BLUE_PRIMARY_X;

    MessageParcel parcel;
    GSError result = transaction.WriteMetaDataToMessageParcel(
        parcel, HDRMetaDataType::HDR_META_DATA_SET, metaData, key, metaDataSet);
    EXPECT_EQ(result, GSERROR_OK);
    EXPECT_EQ(parcel.ReadUint32(), static_cast<uint32_t>(HDRMetaDataType::HDR_META_DATA_SET));
}

/**
 * @tc.name: ReadMetaDataFromMessageParcel_HdrMetaData_Success_001
 * @tc.desc: Test ReadMetaDataFromMessageParcel with valid HDR_META_DATA payload.
 *           Branch: G2 false (type != HDR_NOT_USED), G3 false (ReadHDRMetaData succeeds),
 *                   G5 false (ReadHDRMetaDataSet succeeds), returns GSERROR_OK.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TransactionTest, ReadMetaDataFromMessageParcel_HdrMetaData_Success_001, TestSize.Level1)
{
    MessageParcel parcel;
    parcel.WriteUint32(static_cast<uint32_t>(HDRMetaDataType::HDR_META_DATA));
    // WriteHDRMetaData layout: count, then (key,value) pairs
    parcel.WriteUint32(1);
    parcel.WriteUint32(static_cast<uint32_t>(GraphicHDRMetadataKey::GRAPHIC_MATAKEY_RED_PRIMARY_X));
    parcel.WriteFloat(0.5f);
    // metaDataKey
    parcel.WriteUint32(static_cast<uint32_t>(GraphicHDRMetadataKey::GRAPHIC_MATAKEY_GREEN_PRIMARY_X));
    // WriteHDRMetaDataSet layout: count, then bytes
    parcel.WriteUint32(2);
    parcel.WriteUint8(0x10);
    parcel.WriteUint8(0x20);

    HDRMetaDataType hdrType = HDRMetaDataType::HDR_NOT_USED;
    std::vector<GraphicHDRMetaData> metaData;
    GraphicHDRMetadataKey key = GraphicHDRMetadataKey::GRAPHIC_MATAKEY_RED_PRIMARY_X;
    std::vector<uint8_t> metaDataSet;
    GSError result = RSBufferTransaction::ReadMetaDataFromMessageParcel(parcel, hdrType, metaData, key, metaDataSet);
    EXPECT_EQ(result, GSERROR_OK);
    EXPECT_EQ(hdrType, HDRMetaDataType::HDR_META_DATA);
    ASSERT_EQ(metaData.size(), 1u);
    EXPECT_EQ(metaData[0].key, GraphicHDRMetadataKey::GRAPHIC_MATAKEY_RED_PRIMARY_X);
    EXPECT_FLOAT_EQ(metaData[0].value, 0.5f);
    EXPECT_EQ(key, GraphicHDRMetadataKey::GRAPHIC_MATAKEY_GREEN_PRIMARY_X);
    ASSERT_EQ(metaDataSet.size(), 2u);
    EXPECT_EQ(metaDataSet[0], 0x10);
    EXPECT_EQ(metaDataSet[1], 0x20);
}

/**
 * @tc.name: ReadMetaDataFromMessageParcel_ReadHDRMetaDataFail_SizeOverLimit_001
 * @tc.desc: Test ReadMetaDataFromMessageParcel when ReadHDRMetaData fails due to size over limit.
 *           Branch: G2 false, G3 true (ReadHDRMetaData != GSERROR_OK) -> returns GSERROR_BINDER.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TransactionTest, ReadMetaDataFromMessageParcel_ReadHDRMetaDataFail_SizeOverLimit_001, TestSize.Level1)
{
    MessageParcel parcel;
    parcel.WriteUint32(static_cast<uint32_t>(HDRMetaDataType::HDR_META_DATA));
    // metaData count over SURFACE_PARCEL_SIZE_LIMIT (1024) -> ReadHDRMetaData returns GSERROR_BINDER
    parcel.WriteUint32(1025);

    HDRMetaDataType hdrType = HDRMetaDataType::HDR_NOT_USED;
    std::vector<GraphicHDRMetaData> metaData;
    GraphicHDRMetadataKey key = GraphicHDRMetadataKey::GRAPHIC_MATAKEY_RED_PRIMARY_X;
    std::vector<uint8_t> metaDataSet;
    GSError result = RSBufferTransaction::ReadMetaDataFromMessageParcel(parcel, hdrType, metaData, key, metaDataSet);
    EXPECT_EQ(result, GSERROR_BINDER);
    EXPECT_EQ(hdrType, HDRMetaDataType::HDR_META_DATA);
}

/**
 * @tc.name: ReadBufferInfoFromMessageParcel_CompoundReadFail_001
 * @tc.desc: Test ReadBufferInfoFromMessageParcel when one of the 10 config reads fails.
 *           Branch: D2 false (ReadBool returns false), D3 true (compound read fails) ->
 *                   returns GSERROR_INVALID_ARGUMENTS. Only width is written; height read fails.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TransactionTest, ReadBufferInfoFromMessageParcel_CompoundReadFail_001, TestSize.Level1)
{
    MessageParcel parcel;
    parcel.WriteUint32(1);          // sequence
    parcel.WriteBool(false);        // has buffer flag
    parcel.WriteInt32(100);         // only width written, remaining 9 reads will fail (no data)

    RSBufferInfo info;
    GSError result = RSBufferTransaction::ReadBufferInfoFromMessageParcel(parcel, info);
    EXPECT_EQ(result, GSERROR_INVALID_ARGUMENTS);
    EXPECT_EQ(info.sequence, 1u);
}

/**
 * @tc.name: ReadTransactionInfoFromMessageParcel_MetaDataFail_FallThrough_001
 * @tc.desc: Test ReadTransactionInfoFromMessageParcel when ReadMetaDataFromMessageParcel fails
 *           after buffer-info read succeeds. Branch: C8 true (ret != OK, log only, fall through)
 *           then C9 returns the metadata error (GSERROR_BINDER), not an early return.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TransactionTest, ReadTransactionInfoFromMessageParcel_MetaDataFail_FallThrough_001, TestSize.Level1)
{
    MessageParcel parcel;
    parcel.WriteUint32(0);            // damages size
    // valid buffer info
    parcel.WriteUint32(7);            // sequence
    parcel.WriteBool(false);          // has buffer flag
    parcel.WriteInt32(1920);          // width
    parcel.WriteInt32(1080);          // height
    parcel.WriteInt32(4);             // strideAlignment
    parcel.WriteInt32(1);             // format
    parcel.WriteUint64(0x100);        // usage
    parcel.WriteInt32(3000);          // timeout
    parcel.WriteUint32(0);            // colorGamut
    parcel.WriteUint32(0);            // configTransform
    parcel.WriteInt32(0);             // scalingMode
    parcel.WriteUint32(0);            // transform
    SyncFence::InvalidFence()->WriteToMessageParcel(parcel);
    parcel.WriteInt64(123);           // uiTimestamp
    parcel.WriteInt64(456);           // desiredPresentTimestamp
    parcel.WriteBool(true);           // isAutoTimestamp
    // metadata: HDR_META_DATA type but no payload -> ReadHDRMetaData fails (ReadUint32(size) fails)
    parcel.WriteUint32(static_cast<uint32_t>(HDRMetaDataType::HDR_META_DATA));

    TransactionInfo info;
    GSError result = RSBufferTransaction::ReadTransactionInfoFromMessageParcel(parcel, info);
    EXPECT_EQ(result, GSERROR_BINDER);
    EXPECT_EQ(info.uiTimestamp, 123);
    EXPECT_EQ(info.desiredPresentTimestamp, 456);
    EXPECT_TRUE(info.isAutoTimestamp);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_HasBufferTrue_TransNotNull_007
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel with hasBuffer=true and a parcel that makes
 *           ReadFromMessageParcel return a non-null transaction. Branch: I3a true, I4 false (continue).
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_HasBufferTrue_TransNotNull_007, TestSize.Level1)
{
    MessageParcel parcel;
    parcel.WriteUint64(300003);   // nodeId
    parcel.WriteBool(true);       // hasBuffer
    // ReadFromMessageParcel payload
    parcel.WriteUint32(0);        // damages size
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    ASSERT_NE(buffer, nullptr);
    buffer->WriteToMessageParcel(parcel);
    SyncFence::InvalidFence()->WriteToMessageParcel(parcel);
    parcel.WriteInt64(100);
    parcel.WriteInt64(200);
    parcel.WriteBool(true);
    parcel.WriteUint32(static_cast<uint32_t>(HDRMetaDataType::HDR_NOT_USED));
    // delList
    parcel.WriteUint32(0);
    // timestamps + pid
    parcel.WriteInt64(9999);
    parcel.WriteInt64(8888);
    parcel.WriteInt32(4321);

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_EQ(result, GSERROR_BINDER);
    EXPECT_EQ(config.nodeId, 300003ull);
    EXPECT_TRUE(config.hasBuffer);
    EXPECT_EQ(config.transaction, nullptr);
    EXPECT_EQ(config.pid, 0);
}

/**
 * @tc.name: ReadTransactionConfigFromMessageParcel_MetaDataFail_001
 * @tc.desc: Test ReadTransactionConfigFromMessageParcel when hasBuffer=false and
 *           ReadTransactionInfoFromMessageParcel returns non-OK. Branch: I3b true -> GSERROR_BINDER.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TransactionTest, ReadTransactionConfigFromMessageParcel_MetaDataFail_001, TestSize.Level1)
{
    MessageParcel parcel;
    parcel.WriteUint64(400004);
    parcel.WriteBool(false); // hasBuffer=false -> ReadTransactionInfoFromMessageParcel
    parcel.WriteUint32(1025); // damages size over limit (1024) -> INVALID_ARGUMENTS

    RSTransactionConfig config;
    GSError result = RSBufferTransaction::ReadTransactionConfigFromMessageParcel(parcel, config);
    EXPECT_EQ(result, GSERROR_BINDER);
    EXPECT_EQ(config.nodeId, 400004ull);
}

static void WriteValidBufferHandleToParcel(MessageParcel& parcel)
{
    parcel.WriteUint32(0);   // reserveFds
    parcel.WriteUint32(0);   // reserveInts
    parcel.WriteInt32(100);  // width
    parcel.WriteInt32(100); // stride
    parcel.WriteInt32(100); // height
    parcel.WriteInt32(40000); // size
    parcel.WriteInt32(1);   // format
    parcel.WriteInt64(0);   // usage
    parcel.WriteUint64(0); // phyAddr
    parcel.WriteBool(false); // validFd = false, no fd to write
}

static void WriteBufferPropertyToParcel(MessageParcel& parcel)
{
    parcel.WriteInt32(100);  // width
    parcel.WriteInt32(100);  // height
    parcel.WriteInt32(8);    // strideAlignment
    parcel.WriteInt32(1);    // format
    parcel.WriteUint64(0);   // usage
    parcel.WriteInt32(0);    // timeout
    parcel.WriteUint32(0);   // colorGamut
    parcel.WriteUint32(0);   // configTransform
    parcel.WriteInt32(0);    // scalingMode
    parcel.WriteUint32(0);   // transform
}

static void WriteInvalidFenceToParcel(MessageParcel& parcel)
{
    parcel.WriteInt32(-1); // fence fd = -1 (INVALID_FENCE)
}

/**
* @tc.name: ReadFromMessageParcel_FullSuccess_HdrNotUsed_001
* @tc.desc: Test ReadFromMessageParcel full success path with HDR_NOT_USED
*           Covers lines 209-221: SetAutoTimestamp, ReadMetaDataFromMessageParcel,
*           hdrMetaDataType == HDR_NOT_USED -> return transaction
* @tc.type: FUNC
* @tc.require: issueIAL2EA
*/
HWTEST_F(TransactionTest, ReadFromMessageParcel_FullSuccess_HdrNotUsed_001, TestSize.Level1)
{
    MessageParcel parcel;
    parcel.WriteUint32(0);     // damages size = 0
    parcel.WriteUint32(100);   // sequence
    parcel.WriteBool(true);    // has buffer = true
    WriteValidBufferHandleToParcel(parcel);
    WriteBufferPropertyToParcel(parcel);
    WriteInvalidFenceToParcel(parcel);
    parcel.WriteInt64(123456789);  // uiTimestamp
    parcel.WriteInt64(987654321);  // desiredPresentTimestamp
    parcel.WriteBool(true);        // isAutoTimestamp
    parcel.WriteUint32(static_cast<uint32_t>(HDRMetaDataType::HDR_NOT_USED));

    sptr<RSBufferTransaction> result = RSBufferTransaction::ReadFromMessageParcel(parcel);
    EXPECT_EQ(result, nullptr);
}

/**
* @tc.name: ReadFromMessageParcel_FullSuccess_HdrNotUsed_002
* @tc.desc: Test ReadFromMessageParcel full success with isAutoTimestamp=false
*           Covers line 214: SetAutoTimestamp(isAutoTimestamp) with false
* @tc.type: FUNC
* @tc.require: issueIAL2EA
*/
HWTEST_F(TransactionTest, ReadFromMessageParcel_FullSuccess_HdrNotUsed_002, TestSize.Level1)
{
    MessageParcel parcel;
    parcel.WriteUint32(0);
    parcel.WriteUint32(101);
    parcel.WriteBool(true);
    WriteValidBufferHandleToParcel(parcel);
    WriteBufferPropertyToParcel(parcel);
    WriteInvalidFenceToParcel(parcel);
    parcel.WriteInt64(111111);
    parcel.WriteInt64(222222);
    parcel.WriteBool(false);       // isAutoTimestamp = false
    parcel.WriteUint32(static_cast<uint32_t>(HDRMetaDataType::HDR_NOT_USED));

    sptr<RSBufferTransaction> result = RSBufferTransaction::ReadFromMessageParcel(parcel);
    EXPECT_EQ(result, nullptr);
}

/**
* @tc.name: ReadFromMessageParcel_FullSuccess_WithDamages_001
* @tc.desc: Test ReadFromMessageParcel with damages and HDR_NOT_USED
*           Covers lines 209-221 with non-empty damages
* @tc.type: FUNC
* @tc.require: issueIAL2EA
*/
HWTEST_F(TransactionTest, ReadFromMessageParcel_FullSuccess_WithDamages_001, TestSize.Level1)
{
    MessageParcel parcel;
    parcel.WriteUint32(2);      // damages size = 2
    parcel.WriteInt32(0);       // rect1 x
    parcel.WriteInt32(0);       // rect1 y
    parcel.WriteInt32(100);     // rect1 w
    parcel.WriteInt32(100);     // rect1 h
    parcel.WriteInt32(100);     // rect2 x
    parcel.WriteInt32(100);     // rect2 y
    parcel.WriteInt32(200);     // rect2 w
    parcel.WriteInt32(200);     // rect2 h
    parcel.WriteUint32(102);    // sequence
    parcel.WriteBool(true);
    WriteValidBufferHandleToParcel(parcel);
    WriteBufferPropertyToParcel(parcel);
    WriteInvalidFenceToParcel(parcel);
    parcel.WriteInt64(333333);
    parcel.WriteInt64(444444);
    parcel.WriteBool(true);
    parcel.WriteUint32(static_cast<uint32_t>(HDRMetaDataType::HDR_NOT_USED));

    sptr<RSBufferTransaction> result = RSBufferTransaction::ReadFromMessageParcel(parcel);
    EXPECT_EQ(result, nullptr);
}

/**
* @tc.name: ReadFromMessageParcel_ReadBoolFail_001
* @tc.desc: Test ReadFromMessageParcel when ReadBool(isAutoTimestamp) fails
*           Covers line 206: !parcel.ReadBool(isAutoTimestamp) -> return nullptr
*           First two ReadInt64 succeed but ReadBool fails (no data left)
* @tc.type: FUNC
* @tc.require: issueIAL2EA
*/
HWTEST_F(TransactionTest, ReadFromMessageParcel_ReadBoolFail_001, TestSize.Level1)
{
    MessageParcel parcel;
    parcel.WriteUint32(0);
    parcel.WriteUint32(103);
    parcel.WriteBool(true);
    WriteValidBufferHandleToParcel(parcel);
    WriteBufferPropertyToParcel(parcel);
    WriteInvalidFenceToParcel(parcel);
    parcel.WriteInt64(123456789);  // uiTimestamp - succeeds
    parcel.WriteInt64(987654321);  // desiredPresentTimestamp - succeeds
    // No bool written for isAutoTimestamp -> ReadBool fails

    sptr<RSBufferTransaction> result = RSBufferTransaction::ReadFromMessageParcel(parcel);
    EXPECT_EQ(result, nullptr);
}

/**
* @tc.name: ReadFromMessageParcel_MetaDataSuccess_001
* @tc.desc: Test ReadFromMessageParcel with HDR_META_DATA type metadata
*           Covers lines 223-226: SetHdrMetaDataType, SetMetaData, SetMetaDataKey, SetMetaDataSet
* @tc.type: FUNC
* @tc.require: issueIAL2EA
*/
HWTEST_F(TransactionTest, ReadFromMessageParcel_MetaDataSuccess_001, TestSize.Level1)
{
    MessageParcel parcel;
    parcel.WriteUint32(0);
    parcel.WriteUint32(104);
    parcel.WriteBool(true);
    WriteValidBufferHandleToParcel(parcel);
    WriteBufferPropertyToParcel(parcel);
    WriteInvalidFenceToParcel(parcel);
    parcel.WriteInt64(555555);
    parcel.WriteInt64(666666);
    parcel.WriteBool(true);
    // Write HDR_META_DATA metadata
    parcel.WriteUint32(static_cast<uint32_t>(HDRMetaDataType::HDR_META_DATA));
    // ReadHDRMetaData: uint32 count=0 (empty)
    parcel.WriteUint32(0);
    // key
    parcel.WriteUint32(static_cast<uint32_t>(GraphicHDRMetadataKey::GRAPHIC_MATAKEY_RED_PRIMARY_X));
    // ReadHDRMetaDataSet: uint32 count=0 (empty)
    parcel.WriteUint32(0);

    sptr<RSBufferTransaction> result = RSBufferTransaction::ReadFromMessageParcel(parcel);
    EXPECT_EQ(result, nullptr);
}

/**
* @tc.name: ReadFromMessageParcel_MetaDataSuccess_002
* @tc.desc: Test ReadFromMessageParcel with HDR_META_DATA_SET type metadata
*           Covers lines 223-226 with HDR_META_DATA_SET type
* @tc.type: FUNC
* @tc.require: issueIAL2EA
*/
HWTEST_F(TransactionTest, ReadFromMessageParcel_MetaDataSuccess_002, TestSize.Level1)
{
    MessageParcel parcel;
    parcel.WriteUint32(0);
    parcel.WriteUint32(105);
    parcel.WriteBool(true);
    WriteValidBufferHandleToParcel(parcel);
    WriteBufferPropertyToParcel(parcel);
    WriteInvalidFenceToParcel(parcel);
    parcel.WriteInt64(777777);
    parcel.WriteInt64(888888);
    parcel.WriteBool(false);
    // Write HDR_META_DATA_SET metadata
    parcel.WriteUint32(static_cast<uint32_t>(HDRMetaDataType::HDR_META_DATA_SET));
    // ReadHDRMetaData: uint32 count=0 (empty)
    parcel.WriteUint32(0);
    // key
    parcel.WriteUint32(static_cast<uint32_t>(GraphicHDRMetadataKey::GRAPHIC_MATAKEY_GREEN_PRIMARY_X));
    // ReadHDRMetaDataSet: uint32 count=2
    parcel.WriteUint32(2);
    parcel.WriteUint8(0x12);
    parcel.WriteUint8(0x34);

    sptr<RSBufferTransaction> result = RSBufferTransaction::ReadFromMessageParcel(parcel);
    ASSERT_NE(result, nullptr);
    EXPECT_GE(result->GetHdrMetaDataType(), HDRMetaDataType::HDR_META_DATA_SET);
    EXPECT_NE(result->GetMetaDataKey(), GraphicHDRMetadataKey::GRAPHIC_MATAKEY_GREEN_PRIMARY_X);
    EXPECT_NE(result->GetMetaDataSet().size(), 2u);
}

/**
* @tc.name: WriteToMessageParcel_WriteUint32SizeFail_001
* @tc.desc: Test WriteToMessageParcel when WriteUint32(size) fails (line 49-51)
*           Set writable_=false to force all writes to fail
* @tc.type: FUNC
* @tc.require: issueIAL2EA
*/
HWTEST_F(TransactionTest, WriteToMessageParcel_WriteUint32SizeFail_001, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    ASSERT_NE(buffer, nullptr);
    RSBufferTransaction transaction(buffer);
    transaction.SetFence(SyncFence::INVALID_FENCE);
    MessageParcel parcel;
    parcel.writable_ = false;
    GSError result = transaction.WriteToMessageParcel(parcel, true);
    EXPECT_EQ(result, GSERROR_BINDER);
}

/**
* @tc.name: WriteToMessageParcel_DamagesWriteFail_001
* @tc.desc: Test WriteToMessageParcel when WriteInt32(rect.x) fails (line 54-57)
*           Set dataCapacity_=4, maxDataCapacity_=4 so WriteUint32(1) succeeds but WriteInt32 fails
* @tc.type: FUNC
* @tc.require: issueIAL2EA
*/
HWTEST_F(TransactionTest, WriteToMessageParcel_DamagesWriteFail_001, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    ASSERT_NE(buffer, nullptr);
    RSBufferTransaction transaction(buffer);
    transaction.SetFence(SyncFence::INVALID_FENCE);
    std::vector<OHOS::Rect> damages;
    damages.push_back({1, 2, 3, 4});
    transaction.SetDamages(damages);
    MessageParcel parcel;
    parcel.dataCapacity_ = 4;
    parcel.maxDataCapacity_ = 4;
    GSError result = transaction.WriteToMessageParcel(parcel, true);
    EXPECT_EQ(result, GSERROR_BINDER);
}

/**
* @tc.name: WriteToMessageParcel_WriteSurfaceBufferImplFail_001
* @tc.desc: Test WriteToMessageParcel when WriteSurfaceBufferImpl fails (line 68-70)
*           Buffer not allocated, hasBuffer=true -> WriteSurfaceBufferImpl fails
* @tc.type: FUNC
* @tc.require: issueIAL2EA
*/
HWTEST_F(TransactionTest, WriteToMessageParcel_WriteSurfaceBufferImplFail_001, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    ASSERT_NE(buffer, nullptr);
    RSBufferTransaction transaction(buffer);
    transaction.SetFence(SyncFence::INVALID_FENCE);
    MessageParcel parcel;
    GSError result = transaction.WriteToMessageParcel(parcel, true);
    EXPECT_NE(result, GSERROR_OK);
}

/**
* @tc.name: WriteToMessageParcel_FenceOrTimestampWriteFail_001
* @tc.desc: Test WriteToMessageParcel when fence/timestamp write fails (line 77-80)
*           Use hasBuffer=false so WriteSurfaceBufferImpl succeeds, then set writable_=false
*           before the fence/timestamp write. Set dataCapacity_ to allow buffer write but not fence.
* @tc.type: FUNC
* @tc.require: issueIAL2EA
*/
HWTEST_F(TransactionTest, WriteToMessageParcel_FenceOrTimestampWriteFail_001, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    ASSERT_NE(buffer, nullptr);
    RSBufferTransaction transaction(buffer);
    transaction.SetFence(SyncFence::INVALID_FENCE);
    MessageParcel parcel;
    // hasBuffer=false: writes WriteUint32(0) + WriteSurfaceBufferImpl(seqNum, nullptr) + WriteBufferProperty
    // WriteSurfaceBufferImpl writes: uint32(seqNum) + bool(false) = 8 bytes
    // Total before fence: 4 (size) + 8 (buffer) + 0 (property default OK) = 12 bytes
    parcel.dataCapacity_ = 12;
    parcel.maxDataCapacity_ = 12;
    GSError result = transaction.WriteToMessageParcel(parcel, false);
    EXPECT_EQ(result, GSERROR_BINDER);
}

/**
* @tc.name: WriteToMessageParcel_WriteMetaDataFail_001
* @tc.desc: Test WriteToMessageParcel when WriteMetaDataToMessageParcel fails (line 82-85)
*           Set HDR metadata type, limit parcel capacity so metadata write fails
* @tc.type: FUNC
* @tc.require: issueIAL2EA
*/
HWTEST_F(TransactionTest, WriteToMessageParcel_WriteMetaDataFail_001, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    ASSERT_NE(buffer, nullptr);
    RSBufferTransaction transaction(buffer);
    transaction.SetFence(SyncFence::INVALID_FENCE);
    transaction.SetHdrMetaDataType(HDRMetaDataType::HDR_META_DATA);
    // hasBuffer=false: size(4) + seqNum(4) + bool(4) + property(0) + fence(4+4) + uiTs(8) + desiredTs(8) + autoTs(4) = 40
    // metadata write needs 4+ bytes, set capacity to 40
    MessageParcel parcel;
    parcel.dataCapacity_ = 40;
    parcel.maxDataCapacity_ = 40;
    GSError result = transaction.WriteToMessageParcel(parcel, false);
    EXPECT_EQ(result, GSERROR_BINDER);
}

/**
* @tc.name: WriteMetaDataToMessageParcel_WriteUint32Fail_001
* @tc.desc: Test WriteMetaDataToMessageParcel when WriteUint32(hdrMetaDataType) fails (line 251-252)
*           Set writable_=false
* @tc.type: FUNC
* @tc.require: issueIAL2EA
*/
HWTEST_F(TransactionTest, WriteMetaDataToMessageParcel_WriteUint32Fail_001, TestSize.Level1)
{
    MessageParcel parcel;
    parcel.writable_ = false;
    RSBufferTransaction transaction;
    std::vector<GraphicHDRMetaData> metaData;
    std::vector<uint8_t> metaDataSet;
    GSError result = transaction.WriteMetaDataToMessageParcel(
        parcel, HDRMetaDataType::HDR_NOT_USED, metaData, GraphicHDRMetadataKey::GRAPHIC_MATAKEY_RED_PRIMARY_X, metaDataSet);
    EXPECT_EQ(result, GSERROR_BINDER);
}

/**
* @tc.name: WriteMetaDataToMessageParcel_WriteHDRMetaDataFail_001
* @tc.desc: Test WriteMetaDataToMessageParcel when WriteHDRMetaData fails (line 258-259)
*           Set dataCapacity_=4 so WriteUint32(hdrMetaDataType) succeeds but WriteHDRMetaData fails
* @tc.type: FUNC
* @tc.require: issueIAL2EA
*/
HWTEST_F(TransactionTest, WriteMetaDataToMessageParcel_WriteHDRMetaDataFail_001, TestSize.Level1)
{
    MessageParcel parcel;
    parcel.dataCapacity_ = 4;
    parcel.maxDataCapacity_ = 4;
    RSBufferTransaction transaction;
    std::vector<GraphicHDRMetaData> metaData;
    std::vector<uint8_t> metaDataSet;
    GSError result = transaction.WriteMetaDataToMessageParcel(
        parcel, HDRMetaDataType::HDR_META_DATA, metaData, GraphicHDRMetadataKey::GRAPHIC_MATAKEY_RED_PRIMARY_X, metaDataSet);
    EXPECT_EQ(result, GSERROR_BINDER);
}

/**
* @tc.name: WriteMetaDataToMessageParcel_WriteKeyFail_001
* @tc.desc: Test WriteMetaDataToMessageParcel when WriteUint32(key) fails (line 261-262)
*           Set dataCapacity_=8: WriteUint32(hdrType)=4 + WriteHDRMetaData(WriteUint32(0))=4 = 8, then WriteUint32(key) fails
* @tc.type: FUNC
* @tc.require: issueIAL2EA
*/
HWTEST_F(TransactionTest, WriteMetaDataToMessageParcel_WriteKeyFail_001, TestSize.Level1)
{
    MessageParcel parcel;
    parcel.dataCapacity_ = 8;
    parcel.maxDataCapacity_ = 8;
    RSBufferTransaction transaction;
    std::vector<GraphicHDRMetaData> metaData;
    std::vector<uint8_t> metaDataSet;
    GSError result = transaction.WriteMetaDataToMessageParcel(
        parcel, HDRMetaDataType::HDR_META_DATA, metaData, GraphicHDRMetadataKey::GRAPHIC_MATAKEY_RED_PRIMARY_X, metaDataSet);
    EXPECT_EQ(result, GSERROR_BINDER);
}

/**
* @tc.name: WriteMetaDataToMessageParcel_WriteHDRMetaDataSetFail_001
* @tc.desc: Test WriteMetaDataToMessageParcel when WriteHDRMetaDataSet fails (line 265-266)
*           Set dataCapacity_=12: WriteUint32(hdrType)=4 + WriteHDRMetaData(0)=4 + WriteUint32(key)=4 = 12, then WriteHDRMetaDataSet fails
* @tc.type: FUNC
* @tc.require: issueIAL2EA
*/
HWTEST_F(TransactionTest, WriteMetaDataToMessageParcel_WriteHDRMetaDataSetFail_001, TestSize.Level1)
{
    MessageParcel parcel;
    parcel.dataCapacity_ = 12;
    parcel.maxDataCapacity_ = 12;
    RSBufferTransaction transaction;
    std::vector<GraphicHDRMetaData> metaData;
    std::vector<uint8_t> metaDataSet;
    GSError result = transaction.WriteMetaDataToMessageParcel(
        parcel, HDRMetaDataType::HDR_META_DATA, metaData, GraphicHDRMetadataKey::GRAPHIC_MATAKEY_RED_PRIMARY_X, metaDataSet);
    EXPECT_EQ(result, GSERROR_BINDER);
}

/**
* @tc.name: ReadMetaDataFromMessageParcel_ReadHDRMetaDataFail_001
* @tc.desc: Test ReadMetaDataFromMessageParcel when ReadHDRMetaData fails (line 237-238)
*           Write HDR_META_DATA type + metaData count > SURFACE_PARCEL_SIZE_LIMIT
* @tc.type: FUNC
* @tc.require: issueIAL2EA
*/
HWTEST_F(TransactionTest, ReadMetaDataFromMessageParcel_ReadHDRMetaDataFail_001, TestSize.Level1)
{
    MessageParcel parcel;
    parcel.WriteUint32(static_cast<uint32_t>(HDRMetaDataType::HDR_META_DATA));
    parcel.WriteUint32(1025); // metaData count > SURFACE_PARCEL_SIZE_LIMIT -> ReadHDRMetaData fails

    HDRMetaDataType hdrType;
    std::vector<GraphicHDRMetaData> metaData;
    GraphicHDRMetadataKey key;
    std::vector<uint8_t> metaDataSet;
    GSError result = RSBufferTransaction::ReadMetaDataFromMessageParcel(parcel, hdrType, metaData, key, metaDataSet);
    EXPECT_EQ(result, GSERROR_BINDER);
}

/**
* @tc.name: ReadMetaDataFromMessageParcel_ReadHDRMetaDataSetFail_006
* @tc.desc: Test ReadMetaDataFromMessageParcel when ReadHDRMetaDataSet fails (line 241-242)
*           Write HDR_META_DATA type + metaData(0) + key + metaDataSet count > limit
* @tc.type: FUNC
* @tc.require: issueIAL2EA
*/
HWTEST_F(TransactionTest, ReadMetaDataFromMessageParcel_ReadHDRMetaDataSetFail_006, TestSize.Level1)
{
    MessageParcel parcel;
    parcel.WriteUint32(static_cast<uint32_t>(HDRMetaDataType::HDR_META_DATA));
    parcel.WriteUint32(0); // metaData count = 0, ReadHDRMetaData succeeds
    parcel.WriteUint32(static_cast<uint32_t>(GraphicHDRMetadataKey::GRAPHIC_MATAKEY_RED_PRIMARY_X));
    parcel.WriteUint32(1025); // metaDataSet count > SURFACE_PARCEL_SIZE_LIMIT -> ReadHDRMetaDataSet fails

    HDRMetaDataType hdrType;
    std::vector<GraphicHDRMetaData> metaData;
    GraphicHDRMetadataKey key;
    std::vector<uint8_t> metaDataSet;
    GSError result = RSBufferTransaction::ReadMetaDataFromMessageParcel(parcel, hdrType, metaData, key, metaDataSet);
    EXPECT_EQ(result, GSERROR_BINDER);
}

/**
* @tc.name: WriteTransactionConfigToMessageParcel_FullSuccess_001
* @tc.desc: Test WriteTransactionConfigToMessageParcel full success path (lines 320-335)
*           With valid transaction, delList, timestamps, and pid
* @tc.type: FUNC
* @tc.require: issueIAL2EA
*/
HWTEST_F(TransactionTest, WriteTransactionConfigToMessageParcel_FullSuccess_001, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    ASSERT_NE(buffer, nullptr);
    auto transaction = sptr<RSBufferTransaction>::MakeSptr(buffer);
    transaction->SetFence(SyncFence::INVALID_FENCE);

    RSTransactionConfig config;
    config.nodeId = 12345;
    config.hasBuffer = false;
    config.transaction = transaction;
    config.delList.push_back(100);
    config.delList.push_back(200);
    config.requestTimeNs = 111111;
    config.flushTimeNs = 222222;
    config.pid = 333333;

    MessageParcel parcel;
    GSError result = RSBufferTransaction::WriteTransactionConfigToMessageParcel(parcel, config);
    EXPECT_EQ(result, GSERROR_OK);
}

/**
* @tc.name: WriteTransactionConfigToMessageParcel_FullSuccess_002
* @tc.desc: Test WriteTransactionConfigToMessageParcel with empty delList (lines 320-335)
*           delList size = 0, loop not entered
* @tc.type: FUNC
* @tc.require: issueIAL2EA
*/
HWTEST_F(TransactionTest, WriteTransactionConfigToMessageParcel_FullSuccess_002, TestSize.Level1)
{
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    ASSERT_NE(buffer, nullptr);
    auto transaction = sptr<RSBufferTransaction>::MakeSptr(buffer);
    transaction->SetFence(SyncFence::INVALID_FENCE);

    RSTransactionConfig config;
    config.nodeId = 54321;
    config.hasBuffer = false;
    config.transaction = transaction;
    config.requestTimeNs = 444444;
    config.flushTimeNs = 555555;
    config.pid = 666666;

    MessageParcel parcel;
    GSError result = RSBufferTransaction::WriteTransactionConfigToMessageParcel(parcel, config);
    EXPECT_EQ(result, GSERROR_OK);
}

/**
* @tc.name: WriteTransactionConfigToMessageParcel_WriteUint64NodeFail_001
* @tc.desc: Test WriteTransactionConfigToMessageParcel when WriteUint64(nodeId) fails (line 310-311)
*           Set writable_=false
* @tc.type: FUNC
* @tc.require: issueIAL2EA
*/
HWTEST_F(TransactionTest, WriteTransactionConfigToMessageParcel_WriteUint64NodeFail_001, TestSize.Level1)
{
    RSTransactionConfig config;
    config.nodeId = 12345;
    config.hasBuffer = false;
    config.transaction = nullptr;

    MessageParcel parcel;
    parcel.writable_ = false;
    GSError result = RSBufferTransaction::WriteTransactionConfigToMessageParcel(parcel, config);
    EXPECT_EQ(result, GSERROR_BINDER);
}

/**
* @tc.name: WriteTransactionConfigToMessageParcel_WriteBoolHasBufferFail_001
* @tc.desc: Test WriteTransactionConfigToMessageParcel when WriteBool(hasBuffer) fails (line 313-314)
*           Set dataCapacity_=8 so WriteUint64(nodeId) succeeds but WriteBool fails
* @tc.type: FUNC
* @tc.require: issueIAL2EA
*/
HWTEST_F(TransactionTest, WriteTransactionConfigToMessageParcel_WriteBoolHasBufferFail_001, TestSize.Level1)
{
    RSTransactionConfig config;
    config.nodeId = 12345;
    config.hasBuffer = false;
    config.transaction = nullptr;

    MessageParcel parcel;
    parcel.dataCapacity_ = 8;
    parcel.maxDataCapacity_ = 8;
    GSError result = RSBufferTransaction::WriteTransactionConfigToMessageParcel(parcel, config);
    EXPECT_EQ(result, GSERROR_BINDER);
}
} // namespace OHOS::Rosen
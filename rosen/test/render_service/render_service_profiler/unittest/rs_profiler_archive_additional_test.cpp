/*
 * Copyright (c) 2024 Huawei Device Co., Ltd.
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

#include <cmath>
#include <cstdio>
#include <limits>
#include <sstream>
#include <string>

#include "gtest/gtest.h"
#include "rs_profiler_archive.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS::Rosen {
class RSProfilerArchiveAdditionalTest : public testing::Test {};

struct ArchiveAdditionalRecord {
    static void Serialize(Archive& archive, ArchiveAdditionalRecord& value)
    {
        value.Serialize(archive);
    }

    void Serialize(Archive& archive)
    {
        archive.Serialize(intData).Serialize(stringData);
    }

    bool operator==(const ArchiveAdditionalRecord& other) const
    {
        return intData == other.intData && stringData == other.stringData;
    }

    int intData = 0;
    std::string stringData;
};

HWTEST_F(RSProfilerArchiveAdditionalTest, WriterAndReaderExposeTheirModes, testing::ext::TestSize.Level1)
{
    std::vector<char> data;
    DataWriter writer(data);
    EXPECT_FALSE(writer.IsReading());
    EXPECT_TRUE(writer.Good());
    EXPECT_TRUE(static_cast<bool>(writer));

    DataReader reader(data);
    EXPECT_TRUE(reader.IsReading());
    EXPECT_TRUE(reader.Good());
    EXPECT_FALSE(!reader);
}

HWTEST_F(RSProfilerArchiveAdditionalTest, SignedAndUnsignedIntegerLimitsRoundTrip, testing::ext::TestSize.Level1)
{
    std::vector<char> data;
    DataWriter writer(data);
    int64_t signedValue = std::numeric_limits<int64_t>::min();
    uint64_t unsignedValue = std::numeric_limits<uint64_t>::max();
    writer.Serialize(signedValue).Serialize(unsignedValue);

    DataReader reader(data);
    int64_t signedResult = 0;
    uint64_t unsignedResult = 0;
    reader.Serialize(signedResult).Serialize(unsignedResult);

    EXPECT_EQ(signedResult, signedValue);
    EXPECT_EQ(unsignedResult, unsignedValue);
    EXPECT_TRUE(reader.Good());
}

HWTEST_F(
    RSProfilerArchiveAdditionalTest, PrimitiveVectorRoundTripsEmptyAndPopulatedValues, testing::ext::TestSize.Level1)
{
    std::vector<char> data;
    DataWriter writer(data);
    std::vector<uint8_t> empty;
    std::vector<uint8_t> values { 0, 1, 0x80, 0xff };
    writer.Serialize(empty).Serialize(values);

    DataReader reader(data);
    std::vector<uint8_t> emptyResult { 9 };
    std::vector<uint8_t> valuesResult;
    reader.Serialize(emptyResult).Serialize(valuesResult);

    EXPECT_TRUE(emptyResult.empty());
    EXPECT_EQ(valuesResult, values);
}

HWTEST_F(RSProfilerArchiveAdditionalTest, NullCustomSerializerDoesNotConsumeArchive, testing::ext::TestSize.Level1)
{
    std::vector<char> data;
    DataWriter writer(data);
    std::vector<ArchiveAdditionalRecord> values { { 7, "seven" } };
    writer.Serialize(values, nullptr);
    EXPECT_TRUE(data.empty());

    DataReader reader(data);
    std::vector<ArchiveAdditionalRecord> result { { 9, "unchanged" } };
    reader.Serialize(result, nullptr);
    ASSERT_EQ(result.size(), 1u);
    EXPECT_EQ(result.front().intData, 9);
    EXPECT_EQ(result.front().stringData, "unchanged");
}

HWTEST_F(RSProfilerArchiveAdditionalTest, StreamArchiveRoundTripsStringAndInteger, testing::ext::TestSize.Level1)
{
    std::stringstream stream;
    StringStreamWriter writer(stream);
    std::string text = "stream archive";
    int32_t value = -1024;
    writer.Serialize(text).Serialize(value);

    StringStreamReader reader(stream);
    std::string textResult;
    int32_t valueResult = 0;
    reader.Serialize(textResult).Serialize(valueResult);

    EXPECT_EQ(textResult, text);
    EXPECT_EQ(valueResult, value);
    EXPECT_TRUE(reader.Good());
}

HWTEST_F(RSProfilerArchiveAdditionalTest, OversizedVectorMarksReaderCorrupted, testing::ext::TestSize.Level1)
{
    std::vector<char> data;
    DataWriter writer(data);
    size_t oversizedLength = 128u * 1024u * 1024u;
    writer.Serialize(oversizedLength);

    DataReader reader(data);
    std::vector<uint8_t> values { 1, 2, 3 };
    reader.Serialize(values);

    EXPECT_FALSE(reader.Good());
    EXPECT_TRUE(values.empty());
}

HWTEST_F(RSProfilerArchiveAdditionalTest, ExternalFileArchiveRoundTripsValues, testing::ext::TestSize.Level1)
{
    FILE* file = std::tmpfile();
    ASSERT_NE(file, nullptr);
    const int64_t expected = std::numeric_limits<int64_t>::min();
    {
        FileWriter writer(file);
        int64_t value = expected;
        writer.Serialize(value);
        ASSERT_TRUE(writer.Good());
    }

    ASSERT_EQ(std::fflush(file), 0);
    std::rewind(file);
    {
        FileReader reader(file);
        int64_t actual = 0;
        reader.Serialize(actual);
        EXPECT_TRUE(reader.Good());
        EXPECT_EQ(actual, expected);
    }
    std::fclose(file);
}

HWTEST_F(RSProfilerArchiveAdditionalTest, FloatingPointSpecialValuesRoundTrip, testing::ext::TestSize.Level1)
{
    std::vector<char> data;
    DataWriter writer(data);
    float positiveInfinity = std::numeric_limits<float>::infinity();
    double negativeZero = -0.0;
    double notANumber = std::numeric_limits<double>::quiet_NaN();
    writer.Serialize(positiveInfinity).Serialize(negativeZero).Serialize(notANumber);

    DataReader reader(data);
    float infinityResult = 0.0f;
    double zeroResult = 1.0;
    double nanResult = 0.0;
    reader.Serialize(infinityResult).Serialize(zeroResult).Serialize(nanResult);

    EXPECT_TRUE(std::isinf(infinityResult));
    EXPECT_GT(infinityResult, 0.0f);
    EXPECT_EQ(zeroResult, 0.0);
    EXPECT_TRUE(std::signbit(zeroResult));
    EXPECT_TRUE(std::isnan(nanResult));
}

HWTEST_F(RSProfilerArchiveAdditionalTest, EmbeddedNullBytesArePreservedInStrings, testing::ext::TestSize.Level1)
{
    std::vector<char> data;
    DataWriter writer(data);
    std::string expected { 'a', '\0', 'b', '\0', 'c' };
    writer.Serialize(expected);

    DataReader reader(data);
    std::string actual;
    reader.Serialize(actual);

    EXPECT_EQ(actual.size(), expected.size());
    EXPECT_EQ(actual, expected);
}

HWTEST_F(RSProfilerArchiveAdditionalTest, EmptyStringRoundTripsWithoutPayloadLoss, testing::ext::TestSize.Level1)
{
    std::vector<char> data;
    DataWriter writer(data);
    std::string empty;
    writer.Serialize(empty);
    ASSERT_FALSE(data.empty());

    DataReader reader(data);
    std::string actual = "not empty";
    reader.Serialize(actual);

    EXPECT_TRUE(actual.empty());
    EXPECT_TRUE(reader.Good());
}

HWTEST_F(RSProfilerArchiveAdditionalTest, TruncatedPrimitiveMarksReaderBad, testing::ext::TestSize.Level1)
{
    std::vector<char> data;
    DataWriter writer(data);
    uint16_t firstValue = 0x1234;
    writer.Serialize(firstValue);

    DataReader reader(data);
    uint16_t firstResult = 0;
    uint32_t missingResult = 0xabcdef01;
    reader.Serialize(firstResult).Serialize(missingResult);

    EXPECT_EQ(firstResult, firstValue);
    EXPECT_EQ(missingResult, 0xabcdef01u);
    EXPECT_FALSE(reader.Good());
    EXPECT_FALSE(reader);
}

HWTEST_F(RSProfilerArchiveAdditionalTest, TruncatedStringMarksReaderCorrupted, testing::ext::TestSize.Level1)
{
    std::vector<char> data;
    DataWriter writer(data);
    size_t stringLength = 6;
    writer.Serialize(stringLength);
    char prefix[] { 'o', 'k' };
    writer.Serialize(prefix, sizeof(prefix));

    DataReader reader(data);
    std::string result = "initial value";
    reader.Serialize(result);

    EXPECT_FALSE(reader.Good());
    EXPECT_EQ(result.size(), stringLength);
    EXPECT_EQ(result, "initial");
}

HWTEST_F(RSProfilerArchiveAdditionalTest, FailedStreamReadKeepsArchiveInBadState, testing::ext::TestSize.Level1)
{
    std::stringstream stream;
    StringStreamWriter writer(stream);
    int32_t value = 64;
    writer.Serialize(value);

    StringStreamReader reader(stream);
    int32_t first = 0;
    int32_t missing = 0x12345678;
    reader.Serialize(first).Serialize(missing);

    EXPECT_EQ(first, value);
    EXPECT_EQ(missing, 0x12345678);
    EXPECT_FALSE(reader.Good());
    EXPECT_FALSE(reader);
}

HWTEST_F(RSProfilerArchiveAdditionalTest, TruncatedVectorPayloadMarksReaderCorrupted, testing::ext::TestSize.Level1)
{
    std::vector<char> data;
    DataWriter writer(data);
    size_t elementCount = 2;
    uint8_t firstElement = 17;
    writer.Serialize(elementCount).Serialize(firstElement);

    DataReader reader(data);
    std::vector<uint8_t> values;
    reader.Serialize(values);

    EXPECT_FALSE(reader.Good());
    EXPECT_EQ(values.size(), elementCount);
    EXPECT_EQ(values[0], 0U);
    EXPECT_EQ(values[1], 0U);
}

HWTEST_F(
    RSProfilerArchiveAdditionalTest, OversizedStringLengthClearsResultAndMarksReaderBad, testing::ext::TestSize.Level1)
{
    std::vector<char> data;
    DataWriter writer(data);
    size_t stringLength = 64u * 1024u * 1024u;
    writer.Serialize(stringLength);

    DataReader reader(data);
    std::string value = "previous";
    reader.Serialize(value);

    EXPECT_FALSE(reader.Good());
    EXPECT_TRUE(value.empty());
}

HWTEST_F(RSProfilerArchiveAdditionalTest, ScalarWidthsRoundTripInAConsistentSequence, testing::ext::TestSize.Level1)
{
    std::vector<char> data;
    DataWriter writer(data);
    int8_t signed8 = std::numeric_limits<int8_t>::min(), signed8Result = 0;
    int16_t signed16 = std::numeric_limits<int16_t>::max(), signed16Result = 0;
    int32_t signed32 = std::numeric_limits<int32_t>::min(), signed32Result = 0;
    int64_t signed64 = std::numeric_limits<int64_t>::max(), signed64Result = 0;
    uint8_t unsigned8 = std::numeric_limits<uint8_t>::max(), unsigned8Result = 0;
    uint16_t unsigned16 = std::numeric_limits<uint16_t>::min(), unsigned16Result = 1;
    uint32_t unsigned32 = std::numeric_limits<uint32_t>::max(), unsigned32Result = 0;
    uint64_t unsigned64 = std::numeric_limits<uint64_t>::min(), unsigned64Result = 1;
    float floatValue = -123.5f, floatResult = 0.0f;
    double doubleValue = 987654.125, doubleResult = 0.0;
    writer.Serialize(signed8)
        .Serialize(signed16)
        .Serialize(signed32)
        .Serialize(signed64)
        .Serialize(unsigned8)
        .Serialize(unsigned16)
        .Serialize(unsigned32)
        .Serialize(unsigned64)
        .Serialize(floatValue)
        .Serialize(doubleValue);
    DataReader reader(data);
    reader.Serialize(signed8Result)
        .Serialize(signed16Result)
        .Serialize(signed32Result)
        .Serialize(signed64Result)
        .Serialize(unsigned8Result)
        .Serialize(unsigned16Result)
        .Serialize(unsigned32Result)
        .Serialize(unsigned64Result)
        .Serialize(floatResult)
        .Serialize(doubleResult);
    EXPECT_EQ(signed8Result, signed8);
    EXPECT_EQ(signed16Result, signed16);
    EXPECT_EQ(signed32Result, signed32);
    EXPECT_EQ(signed64Result, signed64);
    EXPECT_EQ(unsigned8Result, unsigned8);
    EXPECT_EQ(unsigned16Result, unsigned16);
    EXPECT_EQ(unsigned32Result, unsigned32);
    EXPECT_EQ(unsigned64Result, unsigned64);
    EXPECT_FLOAT_EQ(floatResult, floatValue);
    EXPECT_DOUBLE_EQ(doubleResult, doubleValue);
    EXPECT_TRUE(reader.Good());
}

HWTEST_F(
    RSProfilerArchiveAdditionalTest, NonFlatVectorRoundTripsEmptyAndHeterogeneousRecords, testing::ext::TestSize.Level1)
{
    std::vector<char> data;
    DataWriter writer(data);
    std::vector<ArchiveAdditionalRecord> empty;
    std::vector<ArchiveAdditionalRecord> records { { std::numeric_limits<int>::min(), "" }, { 0, "zero" },
        { std::numeric_limits<int>::max(), "last record" } };
    writer.SerializeNonFlat(empty).SerializeNonFlat(records);
    DataReader reader(data);
    std::vector<ArchiveAdditionalRecord> emptyResult { { 4, "discarded" } };
    std::vector<ArchiveAdditionalRecord> recordsResult;
    reader.SerializeNonFlat(emptyResult).SerializeNonFlat(recordsResult);
    ASSERT_TRUE(emptyResult.empty());
    ASSERT_EQ(recordsResult.size(), records.size());
    EXPECT_EQ(recordsResult[0].intData, std::numeric_limits<int>::min());
    EXPECT_TRUE(recordsResult[0].stringData.empty());
    EXPECT_EQ(recordsResult[1].intData, 0);
    EXPECT_EQ(recordsResult[1].stringData, "zero");
    EXPECT_EQ(recordsResult[2].intData, std::numeric_limits<int>::max());
    EXPECT_EQ(recordsResult[2].stringData, "last record");
    EXPECT_TRUE(reader.Good());
}

HWTEST_F(RSProfilerArchiveAdditionalTest, FileArchiveReadsMixedRecordsInWriteOrder, testing::ext::TestSize.Level1)
{
    FILE* file = std::tmpfile();
    ASSERT_NE(file, nullptr);
    {
        FileWriter writer(file);
        uint32_t first = 0xabcdef01;
        std::string second = "file archive";
        double third = -0.125;
        writer.Serialize(first).Serialize(second).Serialize(third);
        ASSERT_TRUE(writer.Good());
    }
    ASSERT_EQ(std::fflush(file), 0);
    std::rewind(file);
    {
        FileReader reader(file);
        uint32_t first = 0;
        std::string second;
        double third = 0.0;
        reader.Serialize(first).Serialize(second).Serialize(third);
        EXPECT_EQ(first, 0xabcdef01u);
        EXPECT_EQ(second, "file archive");
        EXPECT_DOUBLE_EQ(third, -0.125);
        EXPECT_TRUE(reader.Good());
    }
    EXPECT_EQ(std::fclose(file), 0);
}

HWTEST_F(
    RSProfilerArchiveAdditionalTest, TruncatedStringStreamDoesNotReadFollowingValues, testing::ext::TestSize.Level1)
{
    std::stringstream stream;
    StringStreamWriter writer(stream);
    size_t declaredLength = 8;
    writer.Serialize(declaredLength);
    char prefix[] = { 's', 'h', 'o', 'r', 't' };
    writer.Serialize(prefix, sizeof(prefix));
    StringStreamReader reader(stream);
    std::string value = "initial";
    int32_t following = 77;
    reader.Serialize(value).Serialize(following);
    EXPECT_FALSE(reader.Good());
    EXPECT_EQ(value.size(), declaredLength);
    EXPECT_EQ(value.substr(0, sizeof(prefix)), "short");
    EXPECT_EQ(following, 77);
}

HWTEST_F(RSProfilerArchiveAdditionalTest, PrimitiveVectorSerializerRoundTripsSeveralBoundaryValues,
    testing::ext::TestSize.Level1)
{
    std::vector<char> data;
    DataWriter writer(data);
    std::vector<int32_t> source { std::numeric_limits<int32_t>::min(), -1, 0, 1, std::numeric_limits<int32_t>::max() };
    const auto serializeInt32 = [](Archive& archive, int32_t& value) { archive.Serialize(value); };
    writer.Serialize(source, serializeInt32);
    DataReader reader(data);
    std::vector<int32_t> result { 42, 43 };
    reader.Serialize(result, serializeInt32);
    EXPECT_EQ(result.size(), source.size());
    EXPECT_EQ(result.front(), std::numeric_limits<int32_t>::min());
    EXPECT_EQ(result[1], -1);
    EXPECT_EQ(result[2], 0);
    EXPECT_EQ(result[3], 1);
    EXPECT_EQ(result.back(), std::numeric_limits<int32_t>::max());
    EXPECT_TRUE(reader.Good());
}

HWTEST_F(RSProfilerArchiveAdditionalTest, SignedByteVectorsRoundTripEverySignTransition, testing::ext::TestSize.Level1)
{
    std::vector<char> data;
    DataWriter writer(data);
    std::vector<int8_t> source { std::numeric_limits<int8_t>::min(), -127, -96, -64, -32, -16, -8, -4, -2, -1, 0, 1, 2,
        4, 8, 16, 32, 64, 96, 126, std::numeric_limits<int8_t>::max() };
    writer.Serialize(source);

    DataReader reader(data);
    std::vector<int8_t> result;
    reader.Serialize(result);

    ASSERT_EQ(result.size(), source.size());
    EXPECT_EQ(result.front(), std::numeric_limits<int8_t>::min());
    EXPECT_EQ(result[1], -127);
    EXPECT_EQ(result[4], -32);
    EXPECT_EQ(result[8], -2);
    EXPECT_EQ(result[9], -1);
    EXPECT_EQ(result[10], 0);
    EXPECT_EQ(result[11], 1);
    EXPECT_EQ(result[12], 2);
    EXPECT_EQ(result[16], 32);
    EXPECT_EQ(result[19], 126);
    EXPECT_EQ(result.back(), std::numeric_limits<int8_t>::max());
    EXPECT_EQ(result, source);
    EXPECT_TRUE(reader.Good());
}

HWTEST_F(RSProfilerArchiveAdditionalTest, SerializerVectorPreservesEmptyAndBinaryStringElements,
    testing::ext::TestSize.Level1)
{
    std::vector<char> data;
    DataWriter writer(data);
    std::vector<std::string> source { "", "plain", std::string { 'a', '\0', 'b' }, "tail", std::string { '\0', '\0' } };
    const auto serializeString = [](Archive& archive, std::string& value) { archive.Serialize(value); };
    writer.Serialize(source, serializeString);

    DataReader reader(data);
    std::vector<std::string> result;
    reader.Serialize(result, serializeString);

    ASSERT_EQ(result.size(), source.size());
    EXPECT_TRUE(result[0].empty());
    EXPECT_EQ(result[1], "plain");
    ASSERT_EQ(result[2].size(), 3u);
    EXPECT_EQ(result[2][0], 'a');
    EXPECT_EQ(result[2][1], '\0');
    EXPECT_EQ(result[2][2], 'b');
    EXPECT_EQ(result[3], "tail");
    ASSERT_EQ(result[4].size(), 2u);
    EXPECT_EQ(result[4][0], '\0');
    EXPECT_EQ(result[4][1], '\0');
    EXPECT_EQ(result, source);
    EXPECT_TRUE(reader.Good());
}

HWTEST_F(RSProfilerArchiveAdditionalTest, FileReaderStopsAfterTruncatedStringPayload, testing::ext::TestSize.Level1)
{
    FILE* file = std::tmpfile();
    ASSERT_NE(file, nullptr);
    {
        FileWriter writer(file);
        size_t declaredLength = 9;
        writer.Serialize(declaredLength);
        char prefix[] = { 's', 'h', 'o', 'r', 't' };
        writer.Serialize(prefix, sizeof(prefix));
        ASSERT_TRUE(writer.Good());
    }

    ASSERT_EQ(std::fflush(file), 0);
    std::rewind(file);
    {
        FileReader reader(file);
        std::string value = "initial";
        int32_t trailingValue = 77;
        reader.Serialize(value).Serialize(trailingValue);
        EXPECT_FALSE(reader.Good());
        EXPECT_EQ(value.size(), 9u);
        EXPECT_EQ(value.substr(0, 5), "short");
        EXPECT_EQ(trailingValue, 77);
    }
    EXPECT_EQ(std::fclose(file), 0);
}

HWTEST_F(RSProfilerArchiveAdditionalTest, SequentialArchivesPreserveIndependentOffsets, testing::ext::TestSize.Level1)
{
    std::vector<char> firstData;
    DataWriter firstWriter(firstData);
    uint32_t firstValue = 0x10203040;
    firstWriter.Serialize(firstValue);

    std::vector<char> secondData;
    DataWriter secondWriter(secondData);
    uint16_t secondValue = 0xabcd;
    secondWriter.Serialize(secondValue);

    DataReader firstReader(firstData);
    DataReader secondReader(secondData);
    uint32_t firstResult = 0;
    uint16_t secondResult = 0;
    firstReader.Serialize(firstResult);
    secondReader.Serialize(secondResult);

    EXPECT_EQ(firstData.size(), sizeof(firstValue));
    EXPECT_EQ(secondData.size(), sizeof(secondValue));
    EXPECT_EQ(firstResult, firstValue);
    EXPECT_EQ(secondResult, secondValue);
    EXPECT_TRUE(firstReader.Good());
    EXPECT_TRUE(secondReader.Good());
}

HWTEST_F(
    RSProfilerArchiveAdditionalTest, FailedDataReadKeepsFollowingDestinationsUnchanged, testing::ext::TestSize.Level1)
{
    std::vector<char> data;
    DataWriter writer(data);
    uint16_t available = 0x3412;
    writer.Serialize(available);

    DataReader reader(data);
    uint16_t first = 0;
    uint32_t missing = 0xabcdef01;
    uint8_t afterFailure = 0x5a;
    reader.Serialize(first).Serialize(missing).Serialize(afterFailure);

    EXPECT_EQ(first, available);
    EXPECT_EQ(missing, 0xabcdef01u);
    EXPECT_EQ(afterFailure, 0x5a);
    EXPECT_FALSE(reader.Good());
    EXPECT_FALSE(static_cast<bool>(reader));
}

HWTEST_F(
    RSProfilerArchiveTest, StringStreamRoundTripsControlCharactersAndFollowingScalar, testing::ext::TestSize.Level1)
{
    std::stringstream stream;
    StringStreamWriter writer(stream);
    std::string text { 'l', 'i', 'n', 'e', '\n', 't', 'a', 'b', '\t', '\0', 'e', 'n', 'd' };
    uint32_t checksum = 0xfedcba98;
    writer.Serialize(text).Serialize(checksum);
    ASSERT_TRUE(writer.Good());

    StringStreamReader reader(stream);
    std::string result;
    uint32_t checksumResult = 0;
    reader.Serialize(result).Serialize(checksumResult);

    EXPECT_EQ(result.size(), text.size());
    EXPECT_EQ(result, text);
    EXPECT_EQ(checksumResult, checksum);
    EXPECT_TRUE(reader.Good());
}

HWTEST_F(
    RSProfilerArchiveAdditionalTest, NonFlatVectorMaintainsRecordOrderAcrossMixedValues, testing::ext::TestSize.Level1)
{
    std::vector<char> data;
    DataWriter writer(data);
    std::vector<ArchiveAdditionalRecord> source { { std::numeric_limits<int>::min(), "minimum" }, { -1, "negative" },
        { 0, "" }, { 1, "positive" }, { 17, std::string { 'b', '\0', 'y', 't', 'e' } },
        { std::numeric_limits<int>::max(), "maximum" } };
    writer.SerializeNonFlat(source);

    DataReader reader(data);
    std::vector<ArchiveAdditionalRecord> result;
    reader.SerializeNonFlat(result);

    ASSERT_EQ(result.size(), source.size());
    EXPECT_EQ(result[0].intData, std::numeric_limits<int>::min());
    EXPECT_EQ(result[0].stringData, "minimum");
    EXPECT_EQ(result[1].intData, -1);
    EXPECT_EQ(result[1].stringData, "negative");
    EXPECT_EQ(result[2].intData, 0);
    EXPECT_TRUE(result[2].stringData.empty());
    EXPECT_EQ(result[3].intData, 1);
    EXPECT_EQ(result[3].stringData, "positive");
    EXPECT_EQ(result[4].intData, 17);
    EXPECT_EQ(result[4].stringData, source[4].stringData);
    EXPECT_EQ(result[5].intData, std::numeric_limits<int>::max());
    EXPECT_EQ(result[5].stringData, "maximum");
    EXPECT_EQ(result, source);
    EXPECT_TRUE(reader.Good());
}

HWTEST_F(RSProfilerArchiveAdditionalTest, CustomSerializerVectorPreservesNarrowSignedBoundaries,
    testing::ext::TestSize.Level1)
{
    std::vector<char> data;
    DataWriter writer(data);
    std::vector<int16_t> source { std::numeric_limits<int16_t>::min(), -32767, -1024, -1, 0, 1, 1024, 32766,
        std::numeric_limits<int16_t>::max() };
    const auto serializeInt16 = [](Archive& archive, int16_t& value) { archive.Serialize(value); };
    writer.Serialize(source, serializeInt16);

    DataReader reader(data);
    std::vector<int16_t> result;
    reader.Serialize(result, serializeInt16);

    ASSERT_EQ(result.size(), source.size());
    EXPECT_EQ(result[0], std::numeric_limits<int16_t>::min());
    EXPECT_EQ(result[1], -32767);
    EXPECT_EQ(result[2], -1024);
    EXPECT_EQ(result[3], -1);
    EXPECT_EQ(result[4], 0);
    EXPECT_EQ(result[5], 1);
    EXPECT_EQ(result[6], 1024);
    EXPECT_EQ(result[7], 32766);
    EXPECT_EQ(result[8], std::numeric_limits<int16_t>::max());
    EXPECT_EQ(result, source);
    EXPECT_TRUE(reader.Good());
}

} // namespace OHOS::Rosen

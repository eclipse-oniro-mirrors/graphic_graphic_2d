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

#include <array>
#include <limits>
#include <list>
#include <unordered_set>
#include <utility>

#include "gtest/gtest.h"
#include "rs_profiler_packet.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS::Rosen {
class RSProfilerPacketAdditionalTest : public testing::Test {};

HWTEST_F(RSProfilerPacketAdditionalTest, EmptyReadAndWriteDoNotAdvancePacket, testing::ext::TestSize.Level1)
{
    Packet packet { Packet::BINARY };
    const auto initialLength = packet.GetLength();
    const auto initialReadPointer = packet.readPointer_;
    const auto initialWritePointer = packet.writePointer_;

    EXPECT_FALSE(packet.Write(nullptr, 0));
    uint8_t value = 0;
    EXPECT_FALSE(packet.Read(&value, 0));
    EXPECT_EQ(packet.GetLength(), initialLength);
    EXPECT_EQ(packet.readPointer_, initialReadPointer);
    EXPECT_EQ(packet.writePointer_, initialWritePointer);
}

HWTEST_F(RSProfilerPacketAdditionalTest, InsufficientPayloadPreservesReadCursorAndOutput, testing::ext::TestSize.Level1)
{
    Packet packet { Packet::BINARY };
    const uint16_t source = 0x1234;
    ASSERT_TRUE(packet.Write(source));
    const auto cursor = packet.readPointer_;
    uint32_t result = 0xabcdef01;

    EXPECT_FALSE(packet.Read(result));
    EXPECT_EQ(result, 0xabcdef01u);
    EXPECT_EQ(packet.readPointer_, cursor);
}

HWTEST_F(RSProfilerPacketAdditionalTest, NullWritePreservesExistingPayload, testing::ext::TestSize.Level1)
{
    Packet packet { Packet::BINARY };
    const uint32_t original = 0x12345678;
    ASSERT_TRUE(packet.Write(original));
    const auto oldLength = packet.GetLength();
    const auto oldCursor = packet.writePointer_;

    EXPECT_FALSE(packet.Write(nullptr, sizeof(uint32_t)));
    EXPECT_EQ(packet.GetLength(), oldLength);
    EXPECT_EQ(packet.writePointer_, oldCursor);
    EXPECT_EQ(packet.Read<uint32_t>(), original);
}

HWTEST_F(RSProfilerPacketAdditionalTest, PayloadGrowthRoundTripsLargeContiguousBuffer, testing::ext::TestSize.Level1)
{
    Packet packet { Packet::BINARY, Packet::HEADER_SIZE };
    std::vector<uint8_t> expected(512);
    for (size_t index = 0; index < expected.size(); ++index) {
        expected[index] = static_cast<uint8_t>(index % 251);
    }

    ASSERT_TRUE(packet.Write(expected));
    EXPECT_GT(packet.GetLength(), Packet::HEADER_SIZE + 64);
    EXPECT_EQ(packet.Read<std::vector<uint8_t>>(expected.size()), expected);
}

HWTEST_F(RSProfilerPacketAdditionalTest, NonContiguousContainerRoundTrips, testing::ext::TestSize.Level1)
{
    Packet packet { Packet::BINARY };
    const std::list<int32_t> expected { -8, 0, 17, 2048 };
    for (const auto value : expected) {
        ASSERT_TRUE(packet.Write(value));
    }

    const auto actual = packet.Read<std::list<int32_t>>(expected.size());
    EXPECT_EQ(actual, expected);
}

HWTEST_F(RSProfilerPacketAdditionalTest, BeginAndEndMatchSerializedLength, testing::ext::TestSize.Level1)
{
    Packet packet { Packet::COMMAND };
    ASSERT_TRUE(packet.Write(uint32_t { 0x10203040 }));
    ASSERT_TRUE(packet.Write(std::string { "payload" }));

    EXPECT_EQ(static_cast<size_t>(packet.End() - packet.Begin()), packet.GetLength());
    EXPECT_EQ(packet.GetPayloadLength(), sizeof(uint32_t) + std::string("payload").size());
}

HWTEST_F(RSProfilerPacketAdditionalTest, CopyCanBeReadWithoutChangingOriginalCursor, testing::ext::TestSize.Level1)
{
    Packet original { Packet::BINARY };
    ASSERT_TRUE(original.Write(uint64_t { 0x0102030405060708ULL }));
    Packet copy = original;

    EXPECT_EQ(copy.Read<uint64_t>(), 0x0102030405060708ULL);
    EXPECT_EQ(copy.readPointer_, copy.writePointer_);
    EXPECT_EQ(original.readPointer_, Packet::HEADER_SIZE);
    EXPECT_EQ(original.GetLength(), copy.GetLength());
}

HWTEST_F(RSProfilerPacketAdditionalTest, ReleasedPacketCanBeReused, testing::ext::TestSize.Level1)
{
    Packet packet { Packet::COMMAND };
    ASSERT_TRUE(packet.Write(std::string { "first" }));
    const auto firstPayload = packet.Release();
    ASSERT_EQ(firstPayload.size(), Packet::HEADER_SIZE + 5);
    EXPECT_EQ(packet.GetType(), Packet::UNKNOWN);
    EXPECT_EQ(packet.GetPayloadLength(), 0u);

    packet.SetType(Packet::BINARY);
    ASSERT_TRUE(packet.Write(uint8_t { 0x7f }));
    EXPECT_EQ(packet.Read<uint8_t>(), 0x7f);
}

HWTEST_F(RSProfilerPacketAdditionalTest, RawReadRejectsPayloadLargerThanRemaining, testing::ext::TestSize.Level1)
{
    Packet packet { Packet::BINARY };
    const std::array<uint8_t, 2> source { 0x31, 0x42 };
    ASSERT_TRUE(packet.Write(source.data(), source.size()));
    std::array<uint8_t, 3> result { 0x11, 0x22, 0x33 };
    const auto cursor = packet.readPointer_;

    EXPECT_FALSE(packet.Read(result.data(), result.size()));
    EXPECT_EQ(packet.readPointer_, cursor);
    EXPECT_EQ(result, (std::array<uint8_t, 3> { 0x11, 0x22, 0x33 }));
}

HWTEST_F(RSProfilerPacketAdditionalTest, EmptyStringDoesNotGrowPayload, testing::ext::TestSize.Level1)
{
    Packet packet { Packet::BINARY };
    const auto oldLength = packet.GetLength();

    EXPECT_FALSE(packet.Write(std::string {}));

    EXPECT_EQ(packet.GetLength(), oldLength);
    EXPECT_EQ(packet.GetPayloadLength(), 0u);
}

HWTEST_F(RSProfilerPacketAdditionalTest, ListContainerUsesElementSerialization, testing::ext::TestSize.Level1)
{
    Packet packet { Packet::BINARY };
    const std::list<int32_t> expected { -1, 0, 1, std::numeric_limits<int32_t>::max() };
    ASSERT_TRUE(packet.Write(expected));

    const auto actual = packet.Read<std::list<int32_t>>(expected.size());

    EXPECT_EQ(actual, expected);
    EXPECT_EQ(packet.readPointer_, packet.writePointer_);
}

HWTEST_F(RSProfilerPacketAdditionalTest, EmbeddedNullBytesSurviveStringRoundTrip, testing::ext::TestSize.Level1)
{
    Packet packet { Packet::BINARY };
    const std::string expected { 'a', '\0', 'b', '\0', 'c' };
    ASSERT_TRUE(packet.Write(expected));

    const auto actual = packet.Read<std::string>(expected.size());

    EXPECT_EQ(actual.size(), expected.size());
    EXPECT_EQ(actual, expected);
}

HWTEST_F(RSProfilerPacketAdditionalTest, ChangingTypePreservesPayloadAndLength, testing::ext::TestSize.Level1)
{
    Packet packet { Packet::BINARY };
    ASSERT_TRUE(packet.Write(uint32_t { 0x55667788 }));
    const auto oldLength = packet.GetLength();

    packet.SetType(Packet::COMMAND);

    EXPECT_TRUE(packet.IsCommand());
    EXPECT_EQ(packet.GetLength(), oldLength);
    EXPECT_EQ(packet.Read<uint32_t>(), 0x55667788u);
}

HWTEST_F(RSProfilerPacketAdditionalTest, CopyPayloadGrowthDoesNotMutateOriginal, testing::ext::TestSize.Level1)
{
    Packet original { Packet::BINARY };
    ASSERT_TRUE(original.Write(uint8_t { 0x42 }));
    Packet copy = original;
    const auto originalLength = original.GetLength();
    const std::vector<uint8_t> appended(128, 0x7f);

    ASSERT_TRUE(copy.Write(appended));

    EXPECT_EQ(original.GetLength(), originalLength);
    EXPECT_EQ(original.Read<uint8_t>(), 0x42);
    EXPECT_EQ(copy.GetPayloadLength(), sizeof(uint8_t) + appended.size());
}

HWTEST_F(RSProfilerPacketAdditionalTest, CopyAssignmentPreservesPayloadAndIndependentReadCursor,
    testing::ext::TestSize.Level1)
{
    Packet original { Packet::BINARY };
    ASSERT_TRUE(original.Write(uint16_t { 0x1234 }));
    ASSERT_TRUE(original.Write(uint32_t { 0xabcdef01 }));
    EXPECT_EQ(original.Read<uint16_t>(), 0x1234);
    Packet assigned { Packet::COMMAND };
    assigned = original;
    EXPECT_EQ(assigned.GetType(), Packet::BINARY);
    EXPECT_EQ(assigned.GetLength(), original.GetLength());
    EXPECT_EQ(assigned.readPointer_, original.readPointer_);
    EXPECT_EQ(assigned.Read<uint32_t>(), 0xabcdef01u);
    EXPECT_EQ(original.Read<uint32_t>(), 0xabcdef01u);
    EXPECT_EQ(assigned.readPointer_, assigned.writePointer_);
    EXPECT_EQ(original.readPointer_, original.writePointer_);
}

HWTEST_F(RSProfilerPacketAdditionalTest, ExactPayloadReadStopsAtEndAndRejectsOneMoreByte, testing::ext::TestSize.Level1)
{
    Packet packet { Packet::BINARY };
    const std::array<uint8_t, 4> source { 0x10, 0x20, 0x30, 0x40 };
    ASSERT_TRUE(packet.Write(source.data(), source.size()));
    std::array<uint8_t, 4> result {};
    ASSERT_TRUE(packet.Read(result.data(), result.size()));
    EXPECT_EQ(result, source);
    EXPECT_EQ(packet.readPointer_, packet.writePointer_);
    uint8_t extra = 0x7f;
    EXPECT_FALSE(packet.Read(&extra, sizeof(extra)));
    EXPECT_EQ(extra, 0x7f);
    EXPECT_EQ(packet.readPointer_, packet.writePointer_);
}

HWTEST_F(
    RSProfilerPacketAdditionalTest, SmallReserveStillInitializesHeaderAndGrowsOnWrite, testing::ext::TestSize.Level1)
{
    Packet packet { Packet::COMMAND, 0 };
    EXPECT_TRUE(packet.IsCommand());
    EXPECT_EQ(packet.GetLength(), Packet::HEADER_SIZE);
    EXPECT_EQ(packet.GetPayloadLength(), 0u);
    const std::string command = "capture-start";
    ASSERT_TRUE(packet.Write(command));
    EXPECT_EQ(packet.GetLength(), Packet::HEADER_SIZE + command.size());
    EXPECT_EQ(packet.GetPayloadLength(), command.size());
    EXPECT_EQ(packet.Read<std::string>(command.size()), command);
    EXPECT_EQ(packet.readPointer_, packet.writePointer_);
}

HWTEST_F(RSProfilerPacketAdditionalTest, ContiguousVectorsRoundTripTheirElementWidths, testing::ext::TestSize.Level1)
{
    Packet packet { Packet::BINARY };
    const std::vector<uint16_t> words { 0, 1, 0x7fff, 0xffff };
    const std::vector<uint64_t> doubleWords { 0, 1, 0x0102030405060708ULL };
    ASSERT_TRUE(packet.Write(words));
    ASSERT_TRUE(packet.Write(doubleWords));
    const auto wordsResult = packet.Read<std::vector<uint16_t>>(words.size());
    const auto doubleWordsResult = packet.Read<std::vector<uint64_t>>(doubleWords.size());
    EXPECT_EQ(wordsResult, words);
    EXPECT_EQ(doubleWordsResult, doubleWords);
    EXPECT_EQ(packet.readPointer_, packet.writePointer_);
    EXPECT_EQ(packet.GetPayloadLength(), words.size() * sizeof(uint16_t) + doubleWords.size() * sizeof(uint64_t));
}

HWTEST_F(
    RSProfilerPacketAdditionalTest, FailedRawReadLeavesDestinationAndCursorUnchanged, testing::ext::TestSize.Level1)
{
    Packet packet { Packet::BINARY };
    ASSERT_TRUE(packet.Write(uint16_t { 0x1357 }));
    const auto initialCursor = packet.readPointer_;
    uint32_t destination = 0x2468ace0;
    EXPECT_FALSE(packet.Read(&destination, sizeof(destination)));
    EXPECT_EQ(destination, 0x2468ace0u);
    EXPECT_EQ(packet.readPointer_, initialCursor);
    EXPECT_EQ(packet.Read<uint16_t>(), 0x1357);
    EXPECT_EQ(packet.readPointer_, packet.writePointer_);
}

HWTEST_F(RSProfilerPacketAdditionalTest, PacketHeaderLengthTracksMixedRawAndTypedWrites, testing::ext::TestSize.Level1)
{
    Packet packet { Packet::COMMAND };
    const std::array<char, 3> command { 'R', 'S', '!' };
    ASSERT_TRUE(packet.Write(command.data(), command.size()));
    ASSERT_TRUE(packet.Write(uint64_t { 0x0102030405060708ULL }));
    EXPECT_EQ(packet.GetLength(), Packet::HEADER_SIZE + command.size() + sizeof(uint64_t));
    EXPECT_EQ(packet.GetPayloadLength(), command.size() + sizeof(uint64_t));
    std::array<char, 3> commandResult {};
    ASSERT_TRUE(packet.Read(commandResult.data(), commandResult.size()));
    EXPECT_EQ(commandResult, command);
    EXPECT_EQ(packet.Read<uint64_t>(), 0x0102030405060708ULL);
    EXPECT_EQ(packet.readPointer_, packet.writePointer_);
}

HWTEST_F(RSProfilerPacketAdditionalTest, ScalarBitPatternsRoundTripAtEachWidth, testing::ext::TestSize.Level1)
{
    Packet packet { Packet::BINARY };
    const int8_t signed8 = std::numeric_limits<int8_t>::min();
    const uint8_t unsigned8 = std::numeric_limits<uint8_t>::max();
    const int16_t signed16 = std::numeric_limits<int16_t>::min();
    const uint16_t unsigned16 = std::numeric_limits<uint16_t>::max();
    const int32_t signed32 = std::numeric_limits<int32_t>::min();
    const uint32_t unsigned32 = std::numeric_limits<uint32_t>::max();
    const int64_t signed64 = std::numeric_limits<int64_t>::min();
    const uint64_t unsigned64 = std::numeric_limits<uint64_t>::max();
    ASSERT_TRUE(packet.Write(signed8));
    ASSERT_TRUE(packet.Write(unsigned8));
    ASSERT_TRUE(packet.Write(signed16));
    ASSERT_TRUE(packet.Write(unsigned16));
    ASSERT_TRUE(packet.Write(signed32));
    ASSERT_TRUE(packet.Write(unsigned32));
    ASSERT_TRUE(packet.Write(signed64));
    ASSERT_TRUE(packet.Write(unsigned64));

    EXPECT_EQ(packet.Read<int8_t>(), signed8);
    EXPECT_EQ(packet.Read<uint8_t>(), unsigned8);
    EXPECT_EQ(packet.Read<int16_t>(), signed16);
    EXPECT_EQ(packet.Read<uint16_t>(), unsigned16);
    EXPECT_EQ(packet.Read<int32_t>(), signed32);
    EXPECT_EQ(packet.Read<uint32_t>(), unsigned32);
    EXPECT_EQ(packet.Read<int64_t>(), signed64);
    EXPECT_EQ(packet.Read<uint64_t>(), unsigned64);
    EXPECT_EQ(packet.readPointer_, packet.writePointer_);
    EXPECT_EQ(packet.GetPayloadLength(), sizeof(signed8) + sizeof(unsigned8) + sizeof(signed16) + sizeof(unsigned16) +
                                             sizeof(signed32) + sizeof(unsigned32) + sizeof(signed64) +
                                             sizeof(unsigned64));
}

HWTEST_F(
    RSProfilerPacketAdditionalTest, FailedContainerReadDoesNotConsumeAvailableScalar, testing::ext::TestSize.Level1)
{
    Packet packet { Packet::BINARY };
    ASSERT_TRUE(packet.Write(uint8_t { 0x6d }));
    const auto cursor = packet.readPointer_;

    const auto incomplete = packet.Read<std::vector<uint32_t>>(1);

    ASSERT_EQ(incomplete.size(), 1u);
    EXPECT_EQ(incomplete.front(), 0u);
    EXPECT_EQ(packet.readPointer_, cursor);
    EXPECT_EQ(packet.Read<uint8_t>(), 0x6d);
    EXPECT_EQ(packet.readPointer_, packet.writePointer_);
}

HWTEST_F(RSProfilerPacketAdditionalTest, MoveConstructionRetainsPayloadAndCursorState, testing::ext::TestSize.Level1)
{
    Packet source { Packet::COMMAND };
    ASSERT_TRUE(source.Write(uint16_t { 0x1234 }));
    ASSERT_TRUE(source.Write(uint64_t { 0x0102030405060708ULL }));
    EXPECT_EQ(source.Read<uint16_t>(), 0x1234);
    const auto expectedCursor = source.readPointer_;
    const auto expectedLength = source.GetLength();

    Packet moved(std::move(source));

    EXPECT_TRUE(moved.IsCommand());
    EXPECT_EQ(moved.GetLength(), expectedLength);
    EXPECT_EQ(moved.readPointer_, expectedCursor);
    EXPECT_EQ(moved.Read<uint64_t>(), 0x0102030405060708ULL);
    EXPECT_EQ(moved.readPointer_, moved.writePointer_);
}

HWTEST_F(RSProfilerPacketAdditionalTest, ReserveSizesBelowHeaderRemainUsable, testing::ext::TestSize.Level1)
{
    const std::array<uint32_t, 4> reserveSizes { 0, 1, static_cast<uint32_t>(Packet::HEADER_SIZE - 1), 256 };
    for (const uint32_t reserveSize : reserveSizes) {
        Packet packet { Packet::BINARY, reserveSize };
        ASSERT_EQ(packet.GetLength(), Packet::HEADER_SIZE);
        ASSERT_EQ(packet.GetPayloadLength(), 0u);
        const uint32_t value = reserveSize + 1;
        ASSERT_TRUE(packet.Write(value));
        EXPECT_EQ(packet.GetLength(), Packet::HEADER_SIZE + sizeof(value));
        EXPECT_EQ(packet.Read<uint32_t>(), value);
        EXPECT_EQ(packet.readPointer_, packet.writePointer_);
    }
}

HWTEST_F(RSProfilerPacketAdditionalTest, EmptyNonContiguousContainerHasNoPayload, testing::ext::TestSize.Level1)
{
    Packet packet { Packet::BINARY };
    const std::list<int32_t> empty;
    const auto initialLength = packet.GetLength();

    EXPECT_TRUE(packet.Write(empty));

    EXPECT_EQ(packet.GetLength(), initialLength);
    EXPECT_EQ(packet.GetPayloadLength(), 0u);
    const auto restored = packet.Read<std::list<int32_t>>(0);
    EXPECT_TRUE(restored.empty());
    EXPECT_EQ(packet.readPointer_, packet.writePointer_);
}

HWTEST_F(
    RSProfilerPacketAdditionalTest, InterleavedReadsAndWritesKeepReadCursorIndependent, testing::ext::TestSize.Level1)
{
    Packet packet { Packet::BINARY };
    ASSERT_TRUE(packet.Write(uint16_t { 0x1234 }));
    ASSERT_TRUE(packet.Write(uint16_t { 0x5678 }));
    EXPECT_EQ(packet.Read<uint16_t>(), 0x1234);
    const auto cursorAfterFirstRead = packet.readPointer_;

    ASSERT_TRUE(packet.Write(uint32_t { 0xabcdef01 }));

    EXPECT_EQ(packet.readPointer_, cursorAfterFirstRead);
    EXPECT_EQ(packet.Read<uint16_t>(), 0x5678);
    EXPECT_EQ(packet.Read<uint32_t>(), 0xabcdef01u);
    EXPECT_EQ(packet.readPointer_, packet.writePointer_);
    EXPECT_EQ(packet.GetPayloadLength(), sizeof(uint16_t) * 2 + sizeof(uint32_t));
}

HWTEST_F(
    RSProfilerPacketAdditionalTest, ConsecutiveRawSlicesReconstructTheOriginalSequence, testing::ext::TestSize.Level1)
{
    Packet packet { Packet::BINARY };
    const std::array<uint8_t, 9> source { 0, 1, 2, 3, 4, 5, 6, 7, 255 };
    ASSERT_TRUE(packet.Write(source.data(), source.size()));
    std::array<uint8_t, 3> first {};
    std::array<uint8_t, 2> second {};
    std::array<uint8_t, 4> third {};

    ASSERT_TRUE(packet.Read(first.data(), first.size()));
    ASSERT_TRUE(packet.Read(second.data(), second.size()));
    ASSERT_TRUE(packet.Read(third.data(), third.size()));

    EXPECT_EQ(first, (std::array<uint8_t, 3> { 0, 1, 2 }));
    EXPECT_EQ(second, (std::array<uint8_t, 2> { 3, 4 }));
    EXPECT_EQ(third, (std::array<uint8_t, 4> { 5, 6, 7, 255 }));
    EXPECT_EQ(packet.readPointer_, packet.writePointer_);
    EXPECT_EQ(packet.GetPayloadLength(), source.size());
    EXPECT_EQ(packet.GetLength(), Packet::HEADER_SIZE + source.size());
    EXPECT_TRUE(packet.IsBinary());
}

} // namespace OHOS::Rosen

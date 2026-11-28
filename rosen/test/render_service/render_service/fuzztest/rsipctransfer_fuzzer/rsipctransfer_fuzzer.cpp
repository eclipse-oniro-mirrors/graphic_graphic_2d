/*
 * Copyright (c) 2026 HUA[REPLACED] Device Co., Ltd.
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
#include "rsipctransfer_fuzzer.h"

#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <vector>
#include <fuzzer/FuzzedDataProvider.h>
#include <message_parcel.h>

#include "transfers/rs_on_hwc_event_transfer.h"
#include "transfers/rs_set_behind_window_filter_enabled_transfer.h"
#include "transfers/rs_set_show_refresh_rate_enabled_transfer.h"
#include "transfers/rs_set_watermark_transfer.h"
#include "transfers/rs_self_drawing_node_rect_change_callback_transfer.h"
#include "transfers/rs_show_watermark_transfer.h"

namespace OHOS::Rosen {
namespace {
// FuzzedDataProvider consumes integrals from the END of the buffer, so a corpus seed has the
// layout: [parcel payload ...][maxEntries:4][selector:1].
//
// F-02: fuzz each Transfer's StubUnmarshalling with a fuzzed parcel payload. Covers PixelMap /
// remote object / count cap branches. maxEntries is fuzzed as well so the live-path cap
// (LIVE_MAX_ENTRIES = 1) rejection branch is hit directly, not only via replay semantics.
// F-05: count = cap+1 / UINT32_MAX / cap = 1 seeds live in corpus/.
// F-07: fuzz ProxyUnmarshalling of sync transfers with a fuzzed reply parcel, covering the
// client-side reply parsing attack surface.
void FuzzTransferStubUnmarshalling(const uint8_t* data, size_t size, uint8_t selector, uint32_t maxEntries)
{
    if (data == nullptr || size == 0) {
        return;
    }
    MessageParcel parcel;
    parcel.WriteUnpadBuffer(data, size);
    int32_t errCode = 0;
    switch (selector % 9) { // NOLINT(hicpp-multiway-paths-covered)
        case 0: {
            [[maybe_unused]] std::shared_ptr<SetShowRefreshRateEnabledTransfer> t =
                SetShowRefreshRateEnabledTransfer::StubUnmarshalling(parcel, maxEntries, errCode);
            break;
        }
        case 1: {
            [[maybe_unused]] std::shared_ptr<SetBehindWindowFilterEnabledTransfer> t =
                SetBehindWindowFilterEnabledTransfer::StubUnmarshalling(parcel, maxEntries, errCode);
            break;
        }
        case 2: {
            [[maybe_unused]] std::shared_ptr<OnHwcEventTransfer> t =
                OnHwcEventTransfer::StubUnmarshalling(parcel, maxEntries, errCode);
            break;
        }
        case 3: {
            [[maybe_unused]] std::shared_ptr<SetWatermarkTransfer> t =
                SetWatermarkTransfer::StubUnmarshalling(parcel, maxEntries, errCode);
            break;
        }
        case 4: {
            [[maybe_unused]] std::shared_ptr<ShowWatermarkTransfer> t =
                ShowWatermarkTransfer::StubUnmarshalling(parcel, maxEntries, errCode);
            break;
        }
        case 5: {
            [[maybe_unused]] std::shared_ptr<SelfDrawingNodeRectChangeCallbackTransfer> t =
                SelfDrawingNodeRectChangeCallbackTransfer::StubUnmarshalling(parcel, maxEntries, errCode);
            break;
        }
        case 6: {
            [[maybe_unused]] std::shared_ptr<UnRegisterSelfDrawingNodeRectChangeCallbackTransfer> t =
                UnRegisterSelfDrawingNodeRectChangeCallbackTransfer::StubUnmarshalling(parcel, maxEntries, errCode);
            break;
        }
        case 7: {
            // reply-parse fuzzing: UnRegister reply carries an int32 result
            std::shared_ptr<UnRegisterSelfDrawingNodeRectChangeCallbackInput> input =
                std::make_shared<UnRegisterSelfDrawingNodeRectChangeCallbackInput>(42);
            UnRegisterSelfDrawingNodeRectChangeCallbackTransfer transfer(input);
            transfer.ProxyUnmarshalling(parcel);
            break;
        }
        case 8: {
            // reply-parse fuzzing: REGISTER reply carries an int32 result
            std::map<pid_t, std::shared_ptr<SelfDrawingNodeRectChangeCallbackInput>> inputs;
            SelfDrawingNodeRectChangeCallbackTransfer transfer(std::move(inputs));
            transfer.ProxyUnmarshalling(parcel);
            break;
        }
    }
    (void)errCode;
}
} // namespace
} // namespace OHOS::Rosen

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    FuzzedDataProvider fdp(data, size);
    uint8_t selector = fdp.ConsumeIntegral<uint8_t>();
    uint32_t maxEntries = fdp.ConsumeIntegral<uint32_t>();
    std::vector<uint8_t> remaining = fdp.ConsumeRemainingBytes<uint8_t>();
    OHOS::Rosen::FuzzTransferStubUnmarshalling(remaining.data(), remaining.size(), selector, maxEntries);
    return 0;
}

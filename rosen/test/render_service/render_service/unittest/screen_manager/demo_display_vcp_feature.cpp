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

#include <iostream>
#include <vector>
#include <string>
#include "transaction/rs_interfaces.h"

using namespace OHOS::Rosen;

int main()
{
    std::cout << "\n===== Demo start =====" << std::endl;
    RSInterfaces& rsIf = RSInterfaces::GetInstance();
    constexpr uint8_t vcpCode = 0x10;
    while(true) {
        std::vector<ScreenId> screenIds = rsIf.GetAllScreenIds();
        std::cout << "GetAllScreenIds count: " << screenIds.size() << std::endl;
        for (ScreenId id : screenIds) {
            std::cout << "\n===== Screen ID: " << id << " =====" << std::endl;

            uint16_t currentValue = 0;
            uint16_t maximumValue = 0;
            int32_t errorCode = 0;

            int32_t getRet = rsIf.GetScreenVCPFeature(id, vcpCode, currentValue, maximumValue, errorCode);
            std::cout << "GetScreenVCPFeature before return: " << getRet
                      <<", currentValue: " << currentValue << ", maximumValue: " << maximumValue
                      << ", errorCode: " << errorCode << std::endl;
            if (getRet == 0 && errorCode == 0) {
                std::cout << "Please input currentValue to set: ";
                uint16_t newValue = 0;
                std::cin >> newValue;

                int32_t setRet = rsIf.SetScreenVCPFeature(id, vcpCode, newValue);
                std::cout << "SetScreenVCPFeature return: " << setRet << ", newValue:" << newValue << std::endl;

                if (setRet == 0) {
                    currentValue = 0;
                    maximumValue = 0;
                    errorCode = 0;
                    int32_t getRet2 = rsIf.GetScreenVCPFeature(id, vcpCode, currentValue, maximumValue, errorCode);
                    std::cout << "GetScreenVCPFeature return after set: " << getRet2
                        << ", currentValue: " << currentValue << ", maximumValue: " << maximumValue
                        << ", errorCode: " << errorCode << std::endl;
                }
            }
        }
        std::cout << "Input 'y' to exit: ";
        char exitChar = 0;
        std::cin >> exitChar;
        if (exitChar == 'y' || exitChar == 'Y') {
            std::cout << "Exiting..." << std::endl;
            break;
        }
    }
    std::cout << "\n===== Demo finished =====" << std::endl;
    return 0;
}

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
#include <optional>
#include <string>
#include <random>
#include <thread>
#include <mutex>
#include <atomic>
#include <vector>

#include "transaction/rs_interfaces.h"

using namespace OHOS;
using namespace OHOS::Rosen;

int main()
{
    std::cout << "========================================" << std::endl;
    std::cout << "SetHgmExclusiveScreen Demo" << std::endl;
    std::cout << "========================================" << std::endl;
    std::cout << "This demo calls RSInterfaces::SetHgmExclusiveScreen." << std::endl;
    std::cout << "SetHgmExclusiveScreen sets the exclusive screen for HGM." << std::endl;
    std::cout << "Passing nullopt disables exclusive mode." << std::endl;
    std::cout << "========================================" << std::endl;
    std::cout << "1. Set exclusive screen (enter screenId)" << std::endl;
    std::cout << "2. Disable exclusive mode (pass nullopt)" << std::endl;
    std::cout << "3. atuo run 200 times  (screenId rand)" << std::endl;
    std::cout << "0. Exit" << std::endl;
    std::cout << "========================================" << std::endl;

    auto& interfaces = RSInterfaces::GetInstance();

    while (true) {
        std::cout << std::endl;
        std::cout << "Please select option (0-3): ";
        int option = -1;
        std::cin >> option;

        if (option == 0) {
            std::cout << "Exiting." << std::endl;
            break;
        } else if (option == 1) {
            std::cout << "Please enter screenId (uint64_t): ";
            ScreenId screenId = 0;
            std::cin >> screenId;
            bool result = interfaces.SetHgmExclusiveScreen(screenId);
            std::cout << "SetHgmExclusiveScreen(screenId=" << screenId << ") returned: "
                      << (result ? "true (success)" : "false (failure)") << std::endl;
        } else if (option == 2) {
            bool result = interfaces.SetHgmExclusiveScreen(std::nullopt);
            std::cout << "SetHgmExclusiveScreen(nullopt) returned: "
                      << (result ? "true (success)" : "false (failure)") << std::endl;
        }  else if (option == 3) {
            constexpr int TOTAL_CALLS = 200;
            constexpr int THREAD_COUNT = 10;
            constexpr int CALLS_PER_THREAD = TOTAL_CALLS / THREAD_COUNT;
            constexpr int RAND_MAX_VAL = 20;
            constexpr int RAND_THRESHOLD = 10;
            std::mutex printMutex;
            std::atomic<int> callIndex{0};

            auto worker = [&](int threadId) {
                std::random_device rd;
                std::mt19937 gen(rd());
                std::uniform_int_distribution<int> dist(0, RAND_MAX_VAL - 1);
                for (int i = 0; i < CALLS_PER_THREAD; ++i) {
                    int randVal = dist(gen);
                    std::optional<ScreenId> screenIdOpt;
                    if (randVal > RAND_THRESHOLD) {
                        screenIdOpt = std::nullopt;
                    } else {
                        screenIdOpt = static_cast<ScreenId>(randVal);
                    }
                    bool result = interfaces.SetHgmExclusiveScreen(screenIdOpt);
                    int idx = callIndex.fetch_add(1) + 1;
                    {
                        std::lock_guard<std::mutex> lock(printMutex);
                        if (screenIdOpt.has_value()) {
                            std::cout << "[Thread " << threadId << "] Call #" << idx
                                      << ": SetHgmExclusiveScreen(screenId=" << screenIdOpt.value()
                                      << ") returned: " << (result ? "true" : "false") << std::endl;
                        } else {
                            std::cout << "[Thread " << threadId << "] Call #" << idx
                                      << ": SetHgmExclusiveScreen(nullopt)"
                                      << " returned: " << (result ? "true" : "false") << std::endl;
                        }
                    }
                }
            };

            std::vector<std::thread> threads;
            threads.reserve(THREAD_COUNT);
            for (int t = 0; t < THREAD_COUNT; ++t) {
                threads.emplace_back(worker, t + 1);
            }
            for (auto& th : threads) {
                th.join();
            }
            std::cout << "All " << TOTAL_CALLS << " calls completed." << std::endl;
        } else {
            std::cout << "Invalid option, please enter 0, 1, 2, or 3." << std::endl;
        }
    }

    return 0;
}

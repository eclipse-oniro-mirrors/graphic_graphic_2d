/*
 * Copyright (c) 2022 Huawei Device Co., Ltd.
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
#include <surface.h>

#include "foundation/window/window_manager/interfaces/innerkits/wm/window.h"

#include "image_source.h"


#include "pixel_map.h"
#include "accesstoken_kit.h"
#include "nativetoken_kit.h"
#include "token_setproc.h"
#include "transaction/rs_interfaces.h"
#include "transaction/rs_transaction.h"
#include "ui/rs_root_node.h"
#include "ui/rs_display_node.h"
#include "ui/rs_surface_node.h"
#include "ui/rs_surface_extractor.h"
#include "ui/rs_ui_director.h"

using namespace OHOS;
using namespace OHOS::Rosen;
using namespace std;

namespace {
shared_ptr<RSNode> rootNode;
shared_ptr<RSCanvasNode> canvasNode;
void Init(shared_ptr<RSUIDirector> rsUiDirector, int width, int height)
{
    cout << "rs pixelmap demo Init Rosen Backend!" << endl;

    rootNode = RSRootNode::Create(false, false, rsUiDirector->GetRSUIContext());
    rootNode->SetBounds(0, 0, width, height);
    rootNode->SetFrame(0, 0, width, height);
    rootNode->SetBackgroundColor(Drawing::Color::COLOR_GREEN);

    rsUiDirector->SetRSRootNode(rootNode->ReinterpretCastTo<RSRootNode>());
    canvasNode = RSCanvasNode::Create(false, false, rsUiDirector->GetRSUIContext());
    canvasNode->SetBounds(50, 50, width - 100, height - 100);
    canvasNode->SetFrame(50, 50, width - 100, height - 100);
    canvasNode->SetBorderColor(0xaaff0000);
    canvasNode->SetBorderWidth(20);
    canvasNode->SetBorderStyle(BorderStyle::SOLID);
    rootNode->AddChild(canvasNode, -1);
}

shared_ptr<Media::PixelMap> DecodePixelMap(const string& pathName, const Media::AllocatorType& allocatorType)
{
    cout << "decode start: ------------ " << pathName << endl;
    cout << "decode 1: CreateImageSource" << endl;
    uint32_t errCode = 0;
    unique_ptr<Media::ImageSource> imageSource =
        Media::ImageSource::CreateImageSource(pathName, Media::SourceOptions(), errCode);
    if (imageSource == nullptr || errCode != 0) {
        cout << "imageSource : " << (imageSource != nullptr) << ", err:" << errCode << endl;
        return nullptr;
    }

    cout << "decode 2: CreatePixelMap" << endl;
    Media::DecodeOptions decodeOpt;
    decodeOpt.allocatorType = allocatorType;
    shared_ptr<Media::PixelMap> pixelmap = imageSource->CreatePixelMap(decodeOpt, errCode);
    if (pixelmap == nullptr || errCode != 0) {
        cout << "pixelmap == nullptr, err:" << errCode << endl;
        return nullptr;
    }

    cout << "w x h: " << pixelmap->GetWidth() << "x" << pixelmap->GetHeight() << endl;
    cout << "AllocatorType: " << (int)pixelmap->GetAllocatorType() << endl;
    cout << "fd: " << (!pixelmap->GetFd() ? "null" : to_string(*(int*)pixelmap->GetFd())) << endl;
    cout << "decode success: ------------" << endl;
    return pixelmap;
}

void InitNativeTokenInfo()
{
    uint64_t tokenId;
    const char *perms[1];
    perms[0] = "ohos.permission.SYSTEM_FLOAT_WINDOW";
    NativeTokenInfoParams infoInstance = {
        .dcapsNum = 0,
        .permsNum = 1,
        .aclsNum = 0,
        .dcaps = NULL,
        .perms = perms,
        .acls = NULL,
        .processName = "rs_uni_render_pixelmap_demo",
        .aplStr = "system_basic",
    };
    tokenId = GetAccessTokenId(&infoInstance);
    SetSelfTokenID(tokenId);
    Security::AccessToken::AccessTokenKit::ReloadNativeTokenInfo();
}

std::shared_ptr<RSUIDirector> CreateRSUIDirector()
{
    auto screenId = RSInterfaces::GetInstance().GetDefaultScreenId();
    sptr<IRemoteObject> connectToRender = RSInterfaces::GetInstance().GetConnectToRenderToken(screenId);
    std::shared_ptr<RSUIDirector> rsUiDirector = OHOS::Rosen::RSUIDirector::Create(connectToRender);
    return rsUiDirector;
}
} // namespace

int main()
{
    InitNativeTokenInfo();

    cout << "rs pixelmap demo start!" << endl;
    auto& rsInterfaces = RSInterfaces::GetInstance();
    auto screenId = rsInterfaces.GetDefaultScreenId();
    if (screenId == INVALID_SCREEN_ID) {
        std::cout << "GetDefaultScreenId failed" << std::endl;
        screenId = 0;
    }

    auto rsUiDirector = CreateRSUIDirector();
    if (rsUiDirector == nullptr) {
        std::cout << "rsUiDirector is nullptr" << std::endl;
        return EXIT_FAILURE;
    }

    std::cout << "Create RSSurfaceNode" << std::endl;
    RSSurfaceNodeConfig config {
        .SurfaceNodeName = "SurfaceLocalMagnificationTest",
        .isSync = true,
    };
    auto rsUIContext = rsUiDirector->GetRSUIContext();
    RSSurfaceNodeType type = RSSurfaceNodeType::DEFAULT;
    auto surfaceNode = RSSurfaceNode::Create(config, type, true, false, rsUIContext);
    if (surfaceNode == nullptr) {
        std::cout << "surfaceNode is nullptr" << std::endl;
        return EXIT_FAILURE;
    }
    surfaceNode->AttachToDisplay(screenId);

    sleep(1);

    cout << "rs demo unirender enable : " << RSSystemProperties::GetUniRenderEnabled() << endl;
    cout << "rs pixelmap demo stage 1: init" << endl;
    rsUiDirector->SetRSSurfaceNode(surfaceNode);
    Init(rsUiDirector, 1260, 2720);
    rsUiDirector->SendMessages();
    sleep(1);

    cout << "rs pixelmap demo stage 2: decode pixelmap" << endl;
    auto allocatorType = Media::AllocatorType::SHARE_MEM_ALLOC;
    shared_ptr<Media::PixelMap> bgpixelmap = DecodePixelMap("/data/local/tmp/test_bg.jpg", allocatorType);
    shared_ptr<Media::PixelMap> maskPixelmap = DecodePixelMap("/data/local/tmp/mask.jpg", allocatorType);

    cout << "rs pixelmap demo stage 3: bgImage" << endl;
    canvasNode->SetBgImageWidth(500);
    canvasNode->SetBgImageHeight(600);
    canvasNode->SetBgImagePositionX(10);
    canvasNode->SetBgImagePositionY(10);

    auto rosenImage = make_shared<Rosen::RSImage>();
    rosenImage->SetPixelMap(bgpixelmap);
    rosenImage->SetImageRepeat(3);
    rosenImage->SetImageFit((int)ImageFit::NONE);
    cout << "SetBgImage" << endl;
    canvasNode->SetBgImage(rosenImage);

    rsUiDirector->SendMessages();
    sleep(2);

    cout << "rs pixelmap demo stage 4: bgImage SetBgImageInnerRect" << endl;
    canvasNode->SetBgImageInnerRect({ 100, 100, 25, 25});

    rsUiDirector->SendMessages();
    sleep(3);

    cout << "rs pixelmap demo stage 5: mask" << endl;
    auto mask = RSMask::CreatePixelMapMask(maskPixelmap);
    surfaceNode->SetMask(mask);
    std::condition_variable m_cv;
    std::mutex m_mutex;
    rsUiDirector->SendMessages([&m_cv]() {
        m_cv.notify_all();
    });
    {
        using namespace std::chrono_literals;
        std::unique_lock<std::mutex> m_lock { m_mutex };
        auto status = m_cv.wait_for(m_lock, 2s);
        if (status == std::cv_status::timeout) {
            std::cout << ">>>N \n";
        } else {
            std::cout << ">>>Y \n";
        }
    }
    sleep(10);

    cout << "rs pixelmap demo end!" << endl;
    return 0;
}

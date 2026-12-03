<div align="center">

# Workbench · work3

**Dylix 的 AI 工作台 + Workbench2 的完整子进程工具链。**

</div>

## 这是什么

work3 以 [yangokok886/Dylix-iOS](https://github.com/yangokok886/Dylix-iOS) 为底座，
把原来在 App 进程内 dlopen Clang 14 / LLD / Perl 的编译方式，整体换成
**posix_spawn 子进程 + 完整 Theos 运行时**：

```
Workbench.app/Toolchain/
├── theos-full/        # 上游 Theos makefiles / bin / logos.pl
├── theos-root/        # make、perl、ldid、dpkg-deb、clang-16、coreutils
├── ollvm/             # Arkari OLLVM（-irobf 系列 pass）
├── swift-toolchain/   # Swift 6.4.3（iOS 原生，swiftc + 标准库）
├── sdks/              # iPhoneOS 16.5 / 17.0 / 26.5
└── helpers/bash
```

- 构建时由 `DylixCompilerEngine` 生成 Theos Makefile，`make` 在子进程中执行；
  Logos（`.x`/`.xm`）、Objective-C/C/C++、Swift 都走同一条 Theos 链路。
- 反汇编（`binary_inspect`）也改为调用 `llvm-mc` 子进程，不再在进程内加载
  libLLVM。仓库里没有 `Vendor/clang.xcframework` / `libLLVM.xcframework` /
  `lld.xcframework` / `perl.xcframework` / `ios_system.xcframework`。
- 内置 SDK 为 16.5 / 17.0 / 26.5；**16.4 SDK 已移除**。

## 包名 / Bundle ID

继承 Workbench：

- 显示名 / 产品名：`Workbench`
- Bundle ID：`com.HuQing.Workbench`
- App Group：`group.com.HuQing.Workbench`

## 构建

CI（`.github/workflows/build.yml`）在 macOS runner 上：

1. 下载 Workbench-Runtime（theos / ollvm / 17.0 / 26.5 SDK）与 Workbench2 的
   Swift 6.4.3 组件，按上面的目录装配进 `Toolchain/`；
2. 生成 iSH 静态库、REipa classdump、libgit2、Alpine rootfs；
3. `xcodebuild` 构建 `Workbench.app`；
4. `ldid -S` + ChOma `ct_bypass` 逐 Mach-O 预签名，写
   `TSPreAppliedExploitType=2`，输出可在 TrollStore 直接安装的 IPA。

本地没有 Xcode 时，以上全部由 GitHub Actions 完成；推送 `main` 即构建，
打 `v*` tag 发布 Release。

## 许可证

底座与第三方组件的许可证见 `LICENSE.Dylix`、`LICENSE.OpenMinis`、
`THIRD_PARTY_NOTICES.md` 及 `DylixResources/ThirdPartyNotices/`。

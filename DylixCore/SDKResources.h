#import <Foundation/Foundation.h>

// Call on the build worker. SDK data is extracted locally, never executed.
NSString *TMCPrepareSDK(NSBundle *bundle, NSString *cacheRoot, NSError **error);

// Supported embedded SDK IDs and project overrides; nil settings means validation failed.
NSDictionary *TMCSDKBuildSettings(NSDictionary *config, NSUserDefaults *defaults, NSError **error);

// [T-ai-sdk-list] 可选的 sdkVersion 集合：工具链里真实存在的版本 + 旧内置 zip 的
// 16.4/26.0。AI 工具 schema 的 enum 与 availableSDKs 都从这里取，别再硬编码。
NSArray<NSString *> *TMCAvailableSDKChoices(void);
NSString *TMCPrepareSelectedSDK(NSBundle *bundle, NSString *cacheRoot, NSString *version, NSError **error);

// Status only: never downloads or extracts on the UI thread.
BOOL TMCSDKIsInstalled(NSBundle *bundle, NSString *cacheRoot, NSString *version);

// Available for selection: installed, bundled, or a locally verified pinned archive.
BOOL TMCSDKIsAvailable(NSBundle *bundle, NSString *cacheRoot, NSString *version);

// DylixCompilerEngine.m — subprocess Theos build engine for work3.
//
// Replaces Dylix's in-process LLVM-14 compiler with a real child process:
// a bundled Theos runtime (makefiles + make + ldid + dpkg-deb), OLLVM clang,
// an optional iOS-native Swift toolchain and iPhoneOS SDKs are invoked through
// posix_spawn. Nothing here dlopen()s clang/libLLVM for compilation; the only
// in-process LLVM left in the app is the read-only disassembler owned by
// TFAIBinary, which is unrelated to building.
//
// Public surface is unchanged: TMCBuildIsRunning(), the two project helpers,
// and the DylixCompilerEngine properties/callbacks the Swift wrapper uses.

#import "DylixCompilerEngine.h"
#import "DylixCompilerDependencies.h"
#import "OutputNaming.h"
#import "DebPackage.h"
#import "DylibSignature.h"
#import "PackageLinking.h"

#import <spawn.h>
#import <TargetConditionals.h>
#import <sys/wait.h>
#import <sys/select.h>
#import <signal.h>
#import <unistd.h>
#import <fcntl.h>
#import <errno.h>
#import <string.h>
#import <stdlib.h>
#import <stdarg.h>
#import <stdio.h>
#import <time.h>

extern char **environ;

#pragma mark - 全局构建状态

static BOOL TMCBuildRunning = NO;
BOOL TMCBuildIsRunning(void) { return TMCBuildRunning; }

#pragma mark - 工程解析（与旧引擎完全一致）

static NSString *DXProjectPath(NSString *root, NSString *relative) {
    if (![relative isKindOfClass:NSString.class] || relative.isAbsolutePath) return nil;
    NSString *base = root.stringByStandardizingPath;
    NSString *path = [root stringByAppendingPathComponent:relative].stringByStandardizingPath;
    return [path hasPrefix:[base stringByAppendingString:@"/"]] ? path : nil;
}

NSDictionary *DylixCompilerProjectConfig(NSString *root) {
    NSData *data = [NSData dataWithContentsOfFile:[root stringByAppendingPathComponent:@"MobileCompiler.json"]];
    id value = data ? [NSJSONSerialization JSONObjectWithData:data options:0 error:nil] : nil;
    return [value isKindOfClass:NSDictionary.class] ? value : @{};
}

NSArray<NSString *> *DylixCompilerSourcePaths(NSString *root) {
    NSDictionary *config = DylixCompilerProjectConfig(root);
    NSMutableArray *paths = [NSMutableArray array];
    NSArray *extensions = @[@"x", @"xm", @"m", @"mm", @"c", @"cpp", @"swift"];
    NSFileManager *fm = NSFileManager.defaultManager;
    NSArray *names = [config[@"sources"] isKindOfClass:NSArray.class] ? config[@"sources"] : nil;
    if (names) {
        for (NSString *name in names) {
            NSString *path = DXProjectPath(root, name);
            if (!path || ![extensions containsObject:path.pathExtension.lowercaseString]) continue;
            BOOL directory = NO;
            if ([fm fileExistsAtPath:path isDirectory:&directory] && !directory) [paths addObject:path];
        }
        return paths;
    }
    // 没有 MobileCompiler.json 时递归扫子目录。以前只列顶层
    // （contentsOfDirectoryAtPath），`Sources/Foo.m` 这种布局会得到 0 个源文件，
    // 报「工程里没有可用源码」，看着像工程坏了。
    NSArray *skip = @[@"build", @".theos", @".build", @"DerivedData", @"packages",
                      @"node_modules", @"__pycache__", @".git", @".svn"];
    NSDirectoryEnumerator *en = [fm enumeratorAtPath:root];
    for (NSString *relative in en) {
        NSArray *parts = [relative pathComponents];
        BOOL skipDir = NO;
        for (NSString *part in parts) if ([skip containsObject:part]) { skipDir = YES; break; }
        if (skipDir) { [en skipDescendants]; continue; }
        if (![extensions containsObject:relative.pathExtension.lowercaseString]) continue;
        BOOL directory = NO;
        NSString *full = [root stringByAppendingPathComponent:relative];
        if ([fm fileExistsAtPath:full isDirectory:&directory] && !directory) [paths addObject:full];
    }
    [paths sortUsingSelector:@selector(compare:)];
    return paths;
}

#pragma mark - 日志

static void DXLog(FILE *log, NSString *format, ...) {
    if (!log) return;
    va_list args;
    va_start(args, format);
    NSString *text = [[NSString alloc] initWithFormat:format arguments:args];
    va_end(args);
    const char *utf8 = text.UTF8String;
    if (utf8) fputs(utf8, log);
    fflush(log);
}

static void DXLogLine(FILE *log, NSString *line) {
    if (!log) return;
    fputs(line.UTF8String ?: "", log);
    fputc('\n', log);
    fflush(log);
}

#pragma mark - 子进程执行（posix_spawn，逐行读、可取消）

/// 子进程可执行性预检。
/// iOS 上 exec 一个 `#!` 脚本一定失败（沙盒里没有 /bin/sh，也没有 /usr/bin/env），
/// 所以脚本不能 "直接 exec"，只能交给工具链里的解释器跑：
///   `perl logos.pl …` / `bash foo.sh …`
/// 这里给出解释器建议；返回 nil 表示是 Mach-O，可直接 exec。
static NSString *DXScriptInterpreter(NSString *path,
                                     NSDictionary<NSString *, NSString *> *environment,
                                     NSString **rejection) {
    if (rejection) *rejection = nil;
    NSFileHandle *handle = [NSFileHandle fileHandleForReadingAtPath:path];
    if (!handle) { if (rejection) *rejection = @"文件无法打开"; return nil; }
    NSData *head = [handle readDataOfLength:200];
    [handle closeFile];
    if (head.length < 4) { if (rejection) *rejection = @"文件过短，不是可执行文件"; return nil; }
    const uint8_t *b = head.bytes;
    BOOL machO = (b[0] == 0xcf && b[1] == 0xfa && b[2] == 0xed && b[3] == 0xfe) ||
                 (b[0] == 0xce && b[1] == 0xfa && b[2] == 0xed && b[3] == 0xfe) ||
                 (b[0] == 0xca && b[1] == 0xfe && b[2] == 0xba && b[3] == 0xbe);
    if (machO) return nil;
    if (!(b[0] == '#' && b[1] == '!')) {
        if (rejection) *rejection = @"不是 Mach-O（文本/静态库都不能在 iOS 上直接 exec）";
        return nil;
    }
    // 取 shebang 行判断解释器类型（`#!/usr/bin/env perl` 也要认）
    NSRange nl = [head rangeOfData:[NSData dataWithBytes:"\n" length:1] options:0 range:NSMakeRange(0, head.length)];
    NSString *shebang = [[NSString alloc] initWithData:(nl.location != NSNotFound ? [head subdataWithRange:NSMakeRange(0, nl.location)] : head)
                                              encoding:NSUTF8StringEncoding] ?: @"";
    if ([shebang containsString:@"perl"]) {
        NSString *perl = environment[@"DYLIX_PERL"];
        if (perl.length) return perl;
        if (rejection) *rejection = @"脚本需要 perl，但工具链里没有可用的 perl";
        return nil;
    }
    if ([shebang containsString:@"python"]) {
        if (rejection) *rejection = @"脚本需要 python；工具链不带 python，请改用 bash/perl 或提供 iOS 可执行的 python";
        return nil;
    }
    // 默认按 POSIX shell 处理（#!/bin/sh、#!/bin/bash、#!/usr/bin/env bash 都归这里）
    NSString *shell = environment[@"DYLIX_SHELL"];
    if (shell.length) return shell;
    if (rejection) *rejection = @"脚本需要 shell，但工具链里没有可用的 bash";
    return nil;
}

/// 运行一个可执行文件（或脚本）并把 stdout/stderr 合并写进 log。
/// isCancelled 每 0.2 秒轮询一次，命中后先 SIGTERM，2 秒后 SIGKILL。
/// 返回 waitpid 的退出码；启动失败返回 -1 并给出 launchError。
static int DXRunProcess(NSString *executable,
                        NSArray<NSString *> *arguments,
                        NSDictionary<NSString *, NSString *> *environment,
                        NSString *workingDirectory,
                        FILE *log,
                        BOOL (^isCancelled)(void),
                        NSMutableString *tail,
                        NSError **launchError) {
    if (launchError) *launchError = nil;
    if (!executable.length || ![[NSFileManager defaultManager] isExecutableFileAtPath:executable]) {
        if (launchError) *launchError = [NSError errorWithDomain:@"Dylix.Build" code:127 userInfo:@{NSLocalizedDescriptionKey:
            [NSString stringWithFormat:@"找不到可执行的工具：%@", executable ?: @"(nil)"]}];
        return -1;
    }

    // envp：以传入字典为准（调用方已含完整系统环境）
    NSDictionary *env = environment ?: @{};

    // 脚本（`#!/bin/sh`、`#!/usr/bin/env perl`）在 iOS 上不能直接 exec：
    // 沙盒里既没有 /bin/sh 也没有 /usr/bin/env。改成「解释器 + 脚本」两段式 argv，
    // 解释器取工具链里的 helpers/bash 或 helpers/perl（由 DYLIX_SHELL / DYLIX_PERL 指定）。
    NSString *rejection = nil;
    NSString *interpreter = DXScriptInterpreter(executable, env, &rejection);
    if (rejection) {
        if (launchError) *launchError = [NSError errorWithDomain:@"Dylix.Build" code:126 userInfo:@{NSLocalizedDescriptionKey:
            [NSString stringWithFormat:@"%@ 不能执行：%@", executable.lastPathComponent, rejection]}];
        return -1;
    }

    // argv（脚本时：[解释器, 脚本, 参数…]）
    NSMutableArray<NSString *> *all = [NSMutableArray array];
    if (interpreter.length) {
        [all addObject:interpreter];
        [all addObject:executable];
    } else {
        [all addObject:executable];
    }
    [all addObjectsFromArray:arguments ?: @[]];
    char **argv = calloc(all.count + 1, sizeof(char *));
    for (NSUInteger i = 0; i < all.count; i++) argv[i] = strdup(all[i].UTF8String ?: "");
    argv[all.count] = NULL;
    NSString *launchPath = interpreter.length ? interpreter : executable;

    char **envp = calloc(env.count + 1, sizeof(char *));
    NSUInteger e = 0;
    for (NSString *key in env) {
        NSString *value = env[key];
        if (![key isKindOfClass:NSString.class] || ![value isKindOfClass:NSString.class]) continue;
        NSString *pair = [NSString stringWithFormat:@"%@=%@", key, value];
        envp[e++] = strdup(pair.UTF8String ?: "");
    }
    envp[e] = NULL;

    int fds[2];
    if (pipe(fds) != 0) {
        if (launchError) *launchError = [NSError errorWithDomain:NSPOSIXErrorDomain code:errno userInfo:@{NSLocalizedDescriptionKey: @"无法创建子进程管道"}];
        for (NSUInteger i = 0; i < all.count; i++) free(argv[i]);
        for (NSUInteger i = 0; i < e; i++) free(envp[i]);
        free(argv); free(envp);
        return -1;
    }
    fcntl(fds[0], F_SETFD, FD_CLOEXEC);

    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0);
    posix_spawn_file_actions_adddup2(&actions, fds[1], STDOUT_FILENO);
    posix_spawn_file_actions_adddup2(&actions, fds[1], STDERR_FILENO);
    // dup2 之后原写端还留在子进程 fd 表里；不关掉的话，孙进程（make → clang）
    // 之外还会有一份多余的写端，父进程的 EOF 判定就永远等不到。
    // fds[1] 若恰好是 0/1/2（调用方关过标准 fd），这里不能关，否则会把刚
    // dup2 出来的 stdout 关掉。
    if (fds[1] > STDERR_FILENO) posix_spawn_file_actions_addclose(&actions, fds[1]);
    // 真正让 workingDirectory 生效：以前这个参数被完全忽略，全部子进程都跑在
    // App 的 cwd（`/`）里，Theos 的 perl/logos、ldid、dpkg-deb 一碰相对路径就出错。
    //
    // iOS 没有 posix_spawn_file_actions_addchdir_np（SDK 标 not available on iOS），
    // 只有 macOS 有。所以这里按平台分支：macOS 用它；iOS 上退回
    // "把 cwd 改成绝对路径 + 让所有调用方传绝对路径"（make 本来就吃 -C）。
    if (workingDirectory.length) {
#if TARGET_OS_OSX
        const char *dir = workingDirectory.fileSystemRepresentation;
        if (posix_spawn_file_actions_addchdir_np(&actions, dir) != 0 && log) {
            DXLogLine(log, [NSString stringWithFormat:@"[warn] 无法设置子进程工作目录：%@", workingDirectory]);
        }
#else
        // iOS：spawn 出来的子进程继承 App 的 cwd。所有工具调用点都用绝对路径，
        // make 用 -C 切换工程目录，因此这里只需要在日志里留痕一次。
        static BOOL warnedWorkingDirectory = NO;
        if (!warnedWorkingDirectory && log) {
            warnedWorkingDirectory = YES;
            DXLogLine(log, [NSString stringWithFormat:@"[info] iOS 无 posix_spawn chdir；子进程沿用 App 的 cwd，工具一律用绝对路径（make -C）：%@", workingDirectory]);
        }
#endif
    }

    // spawn 属性：
    //  · CLOEXEC_DEFAULT：只保留上面 dup2 出来的 0/1/2，App 的 sqlite / socket /
    //    mmap fd 一个都不外泄（否则子进程会持有数据库与网络句柄）。
    //  · SETPGROUP(0)：子进程自成进程组，取消时可整组杀掉（以前只杀 make，
    //    make 派生的 clang/ld 会变成孤儿继续吃 CPU）。
    posix_spawnattr_t attributes;
    posix_spawnattr_init(&attributes);
    short spawnFlags = 0;
    BOOL ownProcessGroup = NO;
#ifdef POSIX_SPAWN_CLOEXEC_DEFAULT
    spawnFlags |= POSIX_SPAWN_CLOEXEC_DEFAULT;
#endif
#ifdef POSIX_SPAWN_SETPGROUP
    if (posix_spawnattr_setpgroup(&attributes, 0) == 0) { spawnFlags |= POSIX_SPAWN_SETPGROUP; ownProcessGroup = YES; }
#endif
    // 信号处置与掩码：exec 会继承父进程「被忽略」的信号和当前线程的信号掩码。
    // App 为了不被管道/Socket 打断，常把 SIGPIPE 设成 SIG_IGN；子进程继承后，
    // `head`/`grep -q` 这类提前退出的消费者一关管道，clang 照样往破管道里写、
    // 返回成功，产物就悄悄是残缺的。掩码同理会把 SIGCHLD/SIGALRM 带进子进程。
    // 这里统一恢复默认处置 + 清空掩码，让工具链看到和裸终端一样的环境。
#ifdef POSIX_SPAWN_SETSIGDEF
    sigset_t defaultSignals;
    sigemptyset(&defaultSignals);
    // 这里是 .m（C 语言编译单元），不能用 C++ 的 range-for + initializer_list。
    int defaultSignalNumbers[] = {SIGHUP, SIGINT, SIGQUIT, SIGPIPE,
                                  SIGTERM, SIGCHLD, SIGALRM, SIGUSR1, SIGUSR2};
    for (size_t s = 0; s < sizeof(defaultSignalNumbers) / sizeof(int); s++) {
        sigaddset(&defaultSignals, defaultSignalNumbers[s]);
    }
    if (posix_spawnattr_setsigdefault(&attributes, &defaultSignals) == 0) {
        spawnFlags |= POSIX_SPAWN_SETSIGDEF;
    }
#endif
#ifdef POSIX_SPAWN_SETSIGMASK
    sigset_t emptyMask;
    sigemptyset(&emptyMask);
    if (posix_spawnattr_setsigmask(&attributes, &emptyMask) == 0) {
        spawnFlags |= POSIX_SPAWN_SETSIGMASK;
    }
#endif
    posix_spawnattr_setflags(&attributes, spawnFlags);

    pid_t pid = 0;
    int spawnStatus = posix_spawn(&pid, launchPath.fileSystemRepresentation, &actions, &attributes, argv, envp);
    posix_spawnattr_destroy(&attributes);
    posix_spawn_file_actions_destroy(&actions);
    close(fds[1]);
    for (NSUInteger i = 0; i < all.count; i++) free(argv[i]);
    for (NSUInteger i = 0; i < e; i++) free(envp[i]);
    free(argv); free(envp);

    if (spawnStatus != 0) {
        close(fds[0]);
        NSString *hint = (spawnStatus == EPERM || spawnStatus == EACCES)
            ? @"（权限被拒：确认包内可执行文件已用平台 entitlements 签名，且 App 由 TrollStore/越狱环境安装）"
            : @"";
        // strerror() 是 C 字符串：%@ 接 char* 在 -Werror 下会直接编不过，统一转成 NSString。
        NSString *errText = [NSString stringWithUTF8String:strerror(spawnStatus)] ?: @"unknown";
        if (launchError) *launchError = [NSError errorWithDomain:NSPOSIXErrorDomain code:spawnStatus
            userInfo:@{NSLocalizedDescriptionKey: [NSString stringWithFormat:@"无法启动 %@（posix_spawn %d：%@）%@",
                executable.lastPathComponent, spawnStatus, errText, hint]}];
        if (log) DXLogLine(log, [NSString stringWithFormat:@"[spawn] %@ 失败 status=%d errno=%d %@ uid=%u",
            executable, spawnStatus, errno, errText, (unsigned)getuid()]);
        return -1;
    }

    BOOL signalled = NO;
    NSDate *termAt = nil;
    char buffer[4096];
    NSMutableString *lineBuffer = [NSMutableString string];
    while (1) {
        fd_set set;
        FD_ZERO(&set);
        FD_SET(fds[0], &set);
        struct timeval timeout = {0, 200000}; // 0.2s
        int ready = select(fds[0] + 1, &set, NULL, NULL, &timeout);
        if (ready > 0) {
            ssize_t n = read(fds[0], buffer, sizeof(buffer));
            if (n <= 0) break;
            NSData *data = [NSData dataWithBytes:buffer length:(NSUInteger)n];
            NSString *chunk = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
            if (!chunk) chunk = [[NSString alloc] initWithData:data encoding:NSISOLatin1StringEncoding];
            if (!chunk) chunk = @"";
            // 按行切分；半行留在 lineBuffer，等下一块。
            NSString *combined = [lineBuffer stringByAppendingString:chunk];
            NSArray<NSString *> *lines = [combined componentsSeparatedByString:@"\n"];
            NSMutableString *keep = [NSMutableString string];
            for (NSUInteger i = 0; i < lines.count; i++) {
                NSString *line = lines[i];
                if (i == lines.count - 1) { [keep appendString:line]; break; }
                if ([line hasSuffix:@"\r"]) line = [line substringToIndex:line.length - 1];
                DXLogLine(log, line);
                if (tail.length < 24000) [tail appendFormat:@"%@\n", line];
            }
            [lineBuffer setString:keep];
        } else if (ready < 0 && errno != EINTR) {
            break;
        }

        if (isCancelled && isCancelled()) {
            if (!signalled) {
                // 建了进程组就整组收（make 派生的 clang / ld 一起）；
                // 没建成就只能杀 make 本身，不能 kill(-pid)——那会打到
                // pid 恰好等于某个进程组 id 的无关进程上。
                if (ownProcessGroup) kill(-pid, SIGTERM);
                kill(pid, SIGTERM);
                signalled = YES;
                termAt = [NSDate date];
                DXLogLine(log, ownProcessGroup
                          ? @"\n[取消] 已向构建进程组发送 SIGTERM，等待退出…"
                          : @"\n[取消] 已向构建进程发送 SIGTERM（无独立进程组），等待退出…");
            } else if (termAt && -[termAt timeIntervalSinceNow] > 2.0) {
                if (ownProcessGroup) kill(-pid, SIGKILL);
                kill(pid, SIGKILL);
                DXLogLine(log, @"[取消] SIGTERM 超时，已发送 SIGKILL");
            }
        }
        // 子进程已退出且管道可能还有数据：继续读到 EOF 为止
        int status = 0;
        pid_t waited = waitpid(pid, &status, WNOHANG);
        if (waited == pid) {
            // 压干管道：写端可能被孙进程继承着，绝不能在这里无限阻塞。
            // 改成非阻塞读 + 2 秒上限，读不完就放弃（日志已落盘）。
            int flags = fcntl(fds[0], F_GETFL, 0);
            if (flags >= 0) fcntl(fds[0], F_SETFL, flags | O_NONBLOCK);
            NSDate *drainDeadline = [NSDate dateWithTimeIntervalSinceNow:2.0];
            while ([drainDeadline timeIntervalSinceNow] > 0) {
                ssize_t got = read(fds[0], buffer, sizeof(buffer));
                if (got > 0) {
                    NSString *chunk = [[NSString alloc] initWithBytes:buffer length:(NSUInteger)got encoding:NSUTF8StringEncoding] ?: @"";
                    for (NSString *line in [chunk componentsSeparatedByString:@"\n"]) DXLogLine(log, line);
                    continue;
                }
                if (got == 0) break;                  // EOF
                if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) break;
                struct timespec pause = {0, 20 * 1000 * 1000};  // 20ms
                nanosleep(&pause, NULL);
            }
            close(fds[0]);
            if (WIFEXITED(status)) return WEXITSTATUS(status);
            if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
            return -1;
        }
    }
    close(fds[0]);
    int status = 0;
    while (waitpid(pid, &status, 0) == -1 && errno == EINTR) {}
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
    return -1;
}

#pragma mark - 工具链定位

/// 工具链根目录。优先 App 包内（随安装签名，二进制才允许 exec），
/// 其次 Documents 下的可扩展目录（Swift 按需安装在这里）。
static NSString *DXExistingToolchainRoot(void) {
    NSMutableArray<NSString *> *candidates = [NSMutableArray array];
    NSString *bundled = [NSBundle.mainBundle.bundlePath stringByAppendingPathComponent:@"Toolchain"];
    [candidates addObject:bundled];
    NSString *documents = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    if (documents.length) {
        [candidates addObject:[documents stringByAppendingPathComponent:@"Dylix/Toolchain"]];
        [candidates addObject:[documents stringByAppendingPathComponent:@"Workbench/Toolchain"]];
    }
    NSFileManager *fm = NSFileManager.defaultManager;
    for (NSString *root in candidates) {
        NSString *makefile = [root stringByAppendingPathComponent:@"theos-full/makefiles/common.mk"];
        if (![fm fileExistsAtPath:makefile]) continue;
        // make 可能来自 theos-root（本仓库 CI）或 ios-tools（Procursus 工具）。
        // 以前只认 theos-root/usr/bin/make，布局一换就整体报“没有工具链”。
        for (NSString *rel in @[@"theos-root/usr/bin/make", @"ios-tools/usr/bin/make",
                                @"theos-root/bin/make", @"ios-tools/bin/make"]) {
            if ([fm isExecutableFileAtPath:[root stringByAppendingPathComponent:rel]]) return root;
        }
    }
    return nil;
}

/// 在工具链里按顺序找第一个可执行文件；找不到返回 nil。
static NSString *DXFindTool(NSString *toolchain, NSArray<NSString *> *relatives) {
    NSFileManager *fm = NSFileManager.defaultManager;
    for (NSString *rel in relatives) {
        NSString *path = [toolchain stringByAppendingPathComponent:rel];
        if ([fm isExecutableFileAtPath:path]) return path;
    }
    return nil;
}

static BOOL DXDirectoryExists(NSString *path) {
    BOOL isDir = NO;
    return path.length > 0 && [NSFileManager.defaultManager fileExistsAtPath:path isDirectory:&isDir] && isDir;
}

/// 子进程环境：只清掉会把越狱/插件注入库带进 clang、make 的 DYLD_* 变量。
/// App 自己被注入是既定环境；让 clang 继承同样的 dylib 会直接 ABI 不匹配。
/// 我们显式设置的 DYLD_LIBRARY_PATH 在 environmentForToolchain: 里重新写入。
static NSDictionary<NSString *, NSString *> *DXSanitizedEnvironment(void) {
    NSMutableDictionary *env = [NSMutableDictionary dictionaryWithDictionary:NSProcessInfo.processInfo.environment];
    NSArray<NSString *> *drop = @[@"DYLD_INSERT_LIBRARIES", @"DYLD_FRAMEWORK_PATH",
                                  @"DYLD_FALLBACK_FRAMEWORK_PATH", @"DYLD_ROOT_PATH",
                                  @"DYLD_SHARED_CACHE_DIR", @"DYLD_SHARED_REGION",
                                  @"DYLD_VERSIONED_LIBRARY_PATH", @"DYLD_VERSIONED_FRAMEWORK_PATH",
                                  @"DYLD_IMAGE_SUFFIX"];
    for (NSString *key in drop) [env removeObjectForKey:key];
    return env;
}

/// 设备侧工具链体检：工具在不在、有没有执行位、属主/权限是多少，全部写进 build.log。
/// iOS 能不能 exec 只看「签名 + 执行位」，不看属主是不是 root；这段就是为了
/// 把「root 二进制」这类猜测变成可核查的现场证据，并在包可写时自动补执行位。
static void DXToolchainPreflight(NSString *toolchain, FILE *log) {
    if (!toolchain.length) return;
    NSFileManager *fm = NSFileManager.defaultManager;
    NSArray<NSArray<NSString *> *> *required = @[
        @[@"make", @"theos-root/usr/bin/make", @"ios-tools/usr/bin/make"],
        @[@"bash", @"helpers/bash", @"ios-tools/usr/bin/bash", @"theos-root/usr/bin/bash"],
        @[@"perl", @"helpers/perl", @"theos-root/usr/bin/perl", @"ios-tools/usr/bin/perl"],
        @[@"ldid", @"theos-root/usr/bin/ldid", @"ios-tools/usr/bin/ldid"],
        @[@"dpkg-deb", @"theos-root/usr/bin/dpkg-deb", @"ios-tools/usr/bin/dpkg-deb"],
        @[@"clang", @"ollvm/bin/clang", @"theos-root/usr/lib/llvm-16/bin/clang"],
        @[@"ld", @"theos-root/usr/bin/ld", @"ios-tools/usr/bin/ld"],
        @[@"strip", @"theos-root/usr/bin/strip", @"ios-tools/usr/bin/strip"],
        @[@"lipo", @"theos-root/usr/bin/lipo", @"ios-tools/usr/bin/lipo"],
        @[@"codesign_allocate", @"theos-root/usr/bin/codesign_allocate"],
        @[@"rsync", @"theos-root/usr/bin/rsync", @"ios-tools/usr/bin/rsync"],
        @[@"swiftc", @"swift-toolchain/usr/bin/swiftc"],
    ];
    DXLog(log, @"[preflight] process uid=%u euid=%u\n", (unsigned)getuid(), (unsigned)geteuid());
    for (NSArray<NSString *> *entry in required) {
        NSString *tool = entry.firstObject;
        NSString *hit = nil;
        for (NSUInteger i = 1; i < entry.count; i++) {
            NSString *path = [toolchain stringByAppendingPathComponent:entry[i]];
            if ([fm isExecutableFileAtPath:path]) { hit = path; break; }
        }
        if (!hit.length) {
            // 找到「文件存在但没有执行位」的那一个，能补就补（包内不可写就只报）。
            NSString *last = [toolchain stringByAppendingPathComponent:entry.lastObject];
            NSDictionary *attrs = [fm attributesOfItemAtPath:last error:nil];
            unsigned bits = [attrs[NSFilePosixPermissions] unsignedIntValue];
            DXLog(log, @"[preflight] ✗ %@ 不可执行（存在=%@ mode=%o）\n",
                  tool, attrs ? @"yes" : @"no", bits);
            if (attrs && bits && [fm isWritableFileAtPath:last] &&
                [fm setAttributes:@{NSFilePosixPermissions: @(bits | 0755)} ofItemAtPath:last error:nil]) {
                DXLog(log, @"[preflight]   已补执行位：%@ → %o\n", entry.lastObject, (bits | 0755));
            }
            continue;
        }
        NSDictionary *attrs = [fm attributesOfItemAtPath:hit error:nil];
        unsigned bits = [attrs[NSFilePosixPermissions] unsignedIntValue];
        NSNumber *owner = attrs[NSFileOwnerAccountID];
        if (bits & 06000) {
            DXLog(log, @"[preflight] ! %@ 带 setuid/setgid（iOS 会忽略，打包时应清掉）：%@\n",
                  tool, hit.lastPathComponent);
        }
        DXLog(log, @"[preflight] ✓ %@ → %@ owner=%u mode=%o\n", tool, hit.lastPathComponent,
              owner.unsignedIntValue, bits);
    }
}

/// Theos 根：包内固定 theos-full；若运行时是平铺布局，退回 theos-root/theos。
static NSString *DXTheosRoot(NSString *toolchain) {
    NSFileManager *fm = NSFileManager.defaultManager;
    for (NSString *relative in @[@"theos-full", @"theos-root/theos", @"theos"]) {
        NSString *root = [toolchain stringByAppendingPathComponent:relative];
        if ([fm fileExistsAtPath:[root stringByAppendingPathComponent:@"makefiles/common.mk"]]) return root;
    }
    return nil;
}

/// Theos 的 makefile 里有一批脚本是「直接 exec」的（`$(THEOS_BIN_PATH)/logos.pl`
/// 之类），而 iOS 上没有 /usr/bin/env、/bin/sh —— kern execve 直接 ENOENT。
/// 打包阶段（package_app.py）已经给包内工具链打过一次补丁；这条是给
/// 「工具链装在 Documents」的场景兜底：确认补丁在，不在且可写就补上。
/// 包内（签名）工具链不动 —— 那是打包阶段的责任，运行期改会破坏签名。
static void DXEnsureTheosScriptPrefixes(NSString *theosRoot, NSString *bundlePath, FILE *log) {
    if (!theosRoot.length) return;
    if (bundlePath.length && [theosRoot hasPrefix:bundlePath]) return;
    NSString *makefiles = [theosRoot stringByAppendingPathComponent:@"makefiles"];
    NSFileManager *fm = NSFileManager.defaultManager;
    if (![fm isWritableFileAtPath:makefiles]) {
        DXLog(log, @"[warn] THEOS makefiles 只读且未打解释器补丁：.x(Logos) / 打包脚本可能无法执行\n");
        return;
    }
    NSArray *pairs = @[
        @[@"$(THEOS_BIN_PATH)/logos.pl", @"$(DYLIX_PERL) $(THEOS_BIN_PATH)/logos.pl"],
        @[@"$(THEOS_BIN_PATH)/gen-commands.pl", @"$(DYLIX_PERL) $(THEOS_BIN_PATH)/gen-commands.pl"],
        @[@"$(THEOS_BIN_PATH)/swift-bootstrapper.pl", @"$(DYLIX_PERL) $(THEOS_BIN_PATH)/swift-bootstrapper.pl"],
        @[@"$(THEOS_BIN_PATH)/fakeroot.sh", @"$(DYLIX_SHELL) $(THEOS_BIN_PATH)/fakeroot.sh"],
        @[@"$(THEOS_BIN_PATH)/convert_xml_plist.sh", @"$(DYLIX_SHELL) $(THEOS_BIN_PATH)/convert_xml_plist.sh"],
        @[@"$(THEOS_BIN_PATH)/package_version.sh", @"$(DYLIX_SHELL) $(THEOS_BIN_PATH)/package_version.sh"],
    ];
    NSUInteger patched = 0;
    NSDirectoryEnumerator *en = [fm enumeratorAtPath:makefiles];
    for (NSString *relative in en) {
        if (![relative.pathExtension.lowercaseString isEqualToString:@"mk"]) continue;
        NSString *path = [makefiles stringByAppendingPathComponent:relative];
        NSString *text = [NSString stringWithContentsOfFile:path encoding:NSUTF8StringEncoding error:nil];
        if (!text.length) continue;
        NSMutableString *out = [NSMutableString string];
        BOOL changed = NO;
        for (NSString *line in [text componentsSeparatedByString:@"\n"]) {
            if ([line containsString:@"firstword"] || [line containsString:@"TARGET_CC ="]
                || [line containsString:@"TARGET_CXX ="] || [line containsString:@"TARGET_SWIFTC ="]) {
                [out appendFormat:@"%@\n", line];
                continue;
            }
            NSString *next = line;
            for (NSArray *pair in pairs) {
                if ([next containsString:pair[1]]) continue;
                next = [next stringByReplacingOccurrencesOfString:pair[0] withString:pair[1]];
            }
            if (![next isEqualToString:line]) changed = YES;
            [out appendFormat:@"%@\n", next];
        }
        if (changed && [out writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:nil]) patched++;
    }
    if (patched) DXLog(log, @"已给 %lu 个 makefile 补上解释器前缀（iOS 不能直接 exec 脚本）\n", (unsigned long)patched);
}

static NSArray<NSString *> *DXSDKDirectories(NSString *toolchain, NSString *theosRoot) {
    NSMutableArray *out = [NSMutableArray array];
    for (NSString *base in @[theosRoot ?: @"", toolchain]) {
        NSString *sdks = [base stringByAppendingPathComponent:@"sdks"];
        for (NSString *name in [NSFileManager.defaultManager contentsOfDirectoryAtPath:sdks error:nil]) {
            if (![name hasSuffix:@".sdk"] || ![name hasPrefix:@"iPhoneOS"]) continue;
            NSString *path = [sdks stringByAppendingPathComponent:name];
            if ([NSFileManager.defaultManager fileExistsAtPath:[path stringByAppendingPathComponent:@"SDKSettings.plist"]] ||
                [NSFileManager.defaultManager fileExistsAtPath:[path stringByAppendingPathComponent:@"SDKSettings.json"]]) {
                if (![out containsObject:path]) [out addObject:path];
            }
        }
    }
    return out;
}

/// [T-ai-sdk-list] 见头文件：AI 的 SDK 白名单不该硬编码。
/// 与引擎内部走同一套「工具链根目录」判定（bundle 优先、其次 Documents 两份）。
static double DXSDKVersionScore(NSString *path);   // 定义在后面，先声明

NSArray<NSString *> *DylixAvailableSDKVersions(void) {
    NSString *toolchain = DXExistingToolchainRoot();
    if (!toolchain.length) return @[];
    NSString *theos = DXTheosRoot(toolchain);
    NSMutableSet<NSString *> *versions = [NSMutableSet set];
    for (NSString *path in DXSDKDirectories(toolchain, theos)) {
        NSString *v = [[path.lastPathComponent stringByReplacingOccurrencesOfString:@"iPhoneOS" withString:@""]
                       stringByReplacingOccurrencesOfString:@".sdk" withString:@""];
        if (v.length) [versions addObject:v];
    }
    return [versions.allObjects sortedArrayUsingComparator:^NSComparisonResult(NSString *a, NSString *b) {
        double sa = DXSDKVersionScore([NSString stringWithFormat:@"iPhoneOS%@.sdk", a]);
        double sb = DXSDKVersionScore([NSString stringWithFormat:@"iPhoneOS%@.sdk", b]);
        if (sa < sb) return NSOrderedAscending;
        if (sa > sb) return NSOrderedDescending;
        return NSOrderedSame;
    }];
}

static double DXSDKVersionScore(NSString *path) {
    NSString *name = path.lastPathComponent;
    NSString *v = [name stringByReplacingOccurrencesOfString:@"iPhoneOS" withString:@""];
    v = [v stringByReplacingOccurrencesOfString:@".sdk" withString:@""];
    NSArray *parts = [v componentsSeparatedByString:@"."];
    double major = parts.count ? [parts[0] doubleValue] : 0;
    double minor = parts.count > 1 ? [parts[1] doubleValue] : 0;
    return major * 1000 + minor;
}

static NSString *DXSelectSDK(NSArray<NSString *> *sdks, NSString *requested) {
    if (!sdks.count) return nil;
    double wanted = 0;
    BOOL hasWanted = NO;
    if (requested.length) { wanted = DXSDKVersionScore([NSString stringWithFormat:@"iPhoneOS%@.sdk", requested]); hasWanted = wanted > 0; }
    if (hasWanted) {
        // 首选完全匹配；其次选不小于请求版本的最低版本；再其次选最高版本。
        NSString *exact = nil;
        NSString *lowestAbove = nil;
        for (NSString *path in sdks) {
            if (DXSDKVersionScore(path) == wanted) { exact = path; break; }
            if (DXSDKVersionScore(path) >= wanted &&
                (!lowestAbove || DXSDKVersionScore(path) < DXSDKVersionScore(lowestAbove))) lowestAbove = path;
        }
        if (exact) return exact;
        if (lowestAbove) return lowestAbove;
    }
    NSString *best = sdks.firstObject;
    for (NSString *path in sdks) if (DXSDKVersionScore(path) > DXSDKVersionScore(best)) best = path;
    return best;
}

#pragma mark - 引擎

@interface DylixCompilerEngine ()
@property (nonatomic, strong) NSMutableString *liveTail;
- (void)progress:(NSString *)label fraction:(double)fraction;
- (void)finishWithReport:(NSDictionary *)report;
- (void)completeBuild:(NSDictionary *)report
                   log:(FILE *)log
              buildDir:(NSString *)buildDir
             startedAt:(NSTimeInterval)startedAt
         startedUptime:(NSTimeInterval)startedUptime
                 error:(NSError *)error
                  tail:(NSString *)tail;
@end

@implementation DylixCompilerEngine

#pragma mark 环境

- (NSDictionary<NSString *, NSString *> *)environmentForToolchain:(NSString *)toolchain
                                                              theos:(NSString *)theosRoot
                                                                sdk:(NSString *)sdk {
    NSMutableDictionary *env = [NSMutableDictionary dictionaryWithDictionary:DXSanitizedEnvironment()];
    NSMutableArray<NSString *> *pathDirs = [NSMutableArray array];
    // 顺序：OLLVM clang 优先，其次 Theos 自带 coreutils / make / ldid。
    // 注意不要再把 theos-root/bin 放进 PATH：那是 usr/bin 的旧布局复制品，
    // rpath 是 @loader_path/../lib 而 theos-root/lib 不存在，一旦被找到就是
    // dyld "Library not loaded"。prepare_toolchain 已经把整棵树删掉。
    [pathDirs addObject:[toolchain stringByAppendingPathComponent:@"ollvm/bin"]];
    [pathDirs addObject:[toolchain stringByAppendingPathComponent:@"theos-root/usr/bin"]];
    [pathDirs addObject:[toolchain stringByAppendingPathComponent:@"theos-root/usr/lib/llvm-16/bin"]];
    [pathDirs addObject:[toolchain stringByAppendingPathComponent:@"bin-lld"]];
    [pathDirs addObject:[toolchain stringByAppendingPathComponent:@"helpers"]];
    [pathDirs addObject:[toolchain stringByAppendingPathComponent:@"theos-full/bin"]];
    [pathDirs addObject:[toolchain stringByAppendingPathComponent:@"ios-tools/usr/bin"]];
    [pathDirs addObject:[toolchain stringByAppendingPathComponent:@"swift-toolchain/usr/bin"]];
    [pathDirs addObjectsFromArray:@[@"/usr/bin", @"/bin", @"/usr/sbin", @"/sbin"]];
    // 不存在的目录留在 PATH 里只会让 `type`/shell 多 stat 几次，还会掩盖
    // 「工具链没装全」的现场；这里先过滤，缺什么由 preflight 明确报出来。
    NSMutableArray<NSString *> *existingPathDirs = [NSMutableArray array];
    for (NSString *dir in pathDirs) {
        if (DXDirectoryExists(dir)) [existingPathDirs addObject:dir];
    }
    env[@"PATH"] = [existingPathDirs componentsJoinedByString:@":"];
    env[@"THEOS"] = theosRoot ?: @"";
    env[@"SYSROOT"] = sdk ?: @"";
    env[@"THEOS_SDK"] = sdk ?: @"";
    env[@"LC_ALL"] = @"C";
    env[@"LANG"] = @"C";
    env[@"COPYFILE_DISABLE"] = @"1";
    env[@"THEOS_PLATFORM_DEB_COMPRESSION_LEVEL"] = @"1";
    env[@"THEOS_USE_FAKEROOT"] = @"0";

    NSMutableArray<NSString *> *libs = [NSMutableArray array];
    [libs addObject:[toolchain stringByAppendingPathComponent:@"theos-root/usr/lib"]];
    [libs addObject:[toolchain stringByAppendingPathComponent:@"theos-root/usr/lib/llvm-16/lib"]];
    [libs addObject:[toolchain stringByAppendingPathComponent:@"ollvm/lib"]];
    [libs addObject:[toolchain stringByAppendingPathComponent:@"swift-toolchain/usr/lib/swift"]];
    // 继承来的 LD_LIBRARY_PATH / DYLD_LIBRARY_PATH 一律不往下传：
    // 越狱/插件环境下它们是注入的库目录，clang 继承后会在 dyld 阶段加载
    // 不相干的 dylib（ABI 不同、符号冲突），表现为编译器一启动就崩。
    // 子进程只用工具链自己的库目录。
    env[@"LD_LIBRARY_PATH"] = [libs componentsJoinedByString:@":"];
    // 注意：不能无条件追加空串。componentsJoinedByString 会在末尾留下一个
    // ':'，而 dyld 把空段当作「当前目录」——子进程会先到工作目录里找 libz 之类
    // 的同名库，链接期偶发加载到错误产物。
    env[@"DYLD_LIBRARY_PATH"] = [libs componentsJoinedByString:@":"];
    // perl 从哪来：theos-root 里有一份，Procursus 的 ios-tools 里也常有一份。
    // 之前 PERL5LIB 只指 theos-root —— 若实际用的是 ios-tools/usr/bin/perl，
    // 它编进去的 @INC 是 /usr/lib/perl5（iOS 上不存在），logos.pl 找不到
    // Digest::MD5 / Module::Load 就整个 `.x` 构建失败。
    NSMutableArray<NSString *> *perlLibs = [NSMutableArray array];
    for (NSString *base in @[@"ios-tools/usr/lib/perl5", @"ios-tools/usr/lib/perl5/site_perl",
                             @"ios-tools/usr/share/perl5", @"ios-tools/usr/lib/perl5/vendor_perl",
                             @"theos-root/usr/lib/perl5", @"theos-root/lib/perl5",
                             @"theos-full/bin/lib"]) {
        NSString *p = [toolchain stringByAppendingPathComponent:base];
        BOOL isDir = NO;
        if ([[NSFileManager defaultManager] fileExistsAtPath:p isDirectory:&isDir] && isDir) [perlLibs addObject:p];
    }
    env[@"PERL5LIB"] = [perlLibs componentsJoinedByString:@":"];
    env[@"PERL_USE_UNSAFE_INC"] = @"1";   // 5.26+ 默认把 "." 移出 @INC，logos.pl 依赖旧行为
    // [T-build-script-shebang] 子进程跑 `#!` 脚本时用的解释器。iOS 上没有
    // /bin/sh、/usr/bin/perl、/usr/bin/env，所以 DXRunProcess 必须显式用这两个
    // 路径去拼「interpreter + script」两段式 argv，否则 Logos(.x)、Theos 的
    // logos.pl / gen-commands.pl / fakeroot.sh 全部 ENOEXEC。
    NSString *shell = DXFindTool(toolchain, @[@"helpers/bash",
                                             @"ios-tools/usr/bin/bash",
                                             @"theos-root/usr/bin/bash",
                                             @"theos-root/bin/bash"]);
    NSString *perl = DXFindTool(toolchain, @[@"helpers/perl",
                                            @"ios-tools/usr/bin/perl",
                                            @"theos-root/usr/bin/perl"]);
    if (shell.length) env[@"DYLIX_SHELL"] = shell;
    if (perl.length) env[@"DYLIX_PERL"] = perl;
    // Theos 的 makefile 用 $(SHELL) 跑 recipe，也用它跑 $(shell …)；
    // 不传就会 fall back 到不存在的 /bin/sh，第一条 recipe 就 not found。
    if (shell.length) env[@"SHELL"] = shell;
    // HOME / TMPDIR：perl（FindBin、File::Temp）与 dpkg-deb 都需要可写的临时目录；
    // 进程继承的 HOME 是 App 容器，正常。iOS 上没有 /tmp，NSTemporaryDirectory
    // 偶尔返回空串（受限容器），此时退到 Documents/tmp 并把它建出来。
    if (![env[@"TMPDIR"] length]) {
        NSString *tmp = NSTemporaryDirectory();
        if (!tmp.length) {
            NSString *documents = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
            tmp = [documents stringByAppendingPathComponent:@"tmp"];
        }
        if (tmp.length) {
            [NSFileManager.defaultManager createDirectoryAtPath:tmp withIntermediateDirectories:YES attributes:nil error:nil];
            env[@"TMPDIR"] = tmp;
        }
    }
    return env;
}

#pragma mark Makefile

static NSString *DXSafeName(NSString *raw) {
    NSMutableString *out = [NSMutableString string];
    for (NSUInteger i = 0; i < raw.length; i++) {
        unichar c = [raw characterAtIndex:i];
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') [out appendFormat:@"%C", c];
        else [out appendString:@"_"];
    }
    if (!out.length) [out appendString:@"DylixProduct"];
    return out;
}

static NSString *DXMakeEscaped(NSString *text) {
    return [text stringByReplacingOccurrencesOfString:@" " withString:@"\\ "];
}

static NSString *DXMakefileForProduct(NSString *product,
                                      NSArray<NSString *> *relativeSources,
                                      NSDictionary *config,
                                      NSString *sdkVersion,
                                      NSString *minimum,
                                      NSString *arch,
                                      NSString *scheme,
                                      NSString *installName) {
    NSString *safe = DXSafeName(product);
    NSMutableArray *lines = [NSMutableArray array];
    [lines addObject:@"# 由 Dylix work3 生成 · 子进程 Theos 构建"];
    [lines addObject:[NSString stringWithFormat:@"TARGET = iphone:clang:%@:%@", sdkVersion, minimum]];
    [lines addObject:[NSString stringWithFormat:@"ARCHS = %@", arch]];
    if (scheme.length) [lines addObject:[NSString stringWithFormat:@"THEOS_PACKAGE_SCHEME = %@", scheme]];
    [lines addObject:@"include $(THEOS)/makefiles/common.mk"];
    [lines addObject:@""];
    [lines addObject:[NSString stringWithFormat:@"TWEAK_NAME = %@", safe]];
    [lines addObject:[NSString stringWithFormat:@"%@_FILES = %@", safe,
        DXMakeEscaped([relativeSources componentsJoinedByString:@" "])]];

    NSMutableArray *flags = [NSMutableArray array];
    if (![config[@"objcArc"] isEqual:@NO]) [flags addObject:@"-fobjc-arc"];
    NSString *optimization = config[@"optimization"];
    if (![optimization isKindOfClass:NSString.class] || !optimization.length) optimization = @"-O2";
    if ([@[@"-O0", @"-O1", @"-O2", @"-O3", @"-Os", @"-Oz"] containsObject:optimization]) [flags addObject:optimization];
    NSString *cxx = config[@"cxxStandard"];
    if ([@[@"c++98", @"gnu++98", @"c++11", @"gnu++11", @"c++14", @"gnu++14", @"c++17", @"gnu++17", @"c++20", @"gnu++20"] containsObject:cxx])
        [flags addObject:[@"-std=" stringByAppendingString:cxx]];
    for (NSString *include in config[@"includeDirectories"]) {
        if (![include isKindOfClass:NSString.class]) continue;
        NSString *p = [include isEqualToString:@"."] ? @"$(THEOS_PROJECT_DIR)" : include;
        [flags addObject:[NSString stringWithFormat:@"-I%@", DXMakeEscaped(p)]];
    }
    for (NSString *define in config[@"defines"]) {
        if (![define isKindOfClass:NSString.class] || !define.length) continue;
        [flags addObject:[@"-D" stringByAppendingString:DXMakeEscaped(define)]];
    }
    for (NSString *warning in config[@"warningFlags"]) {
        if ([warning isKindOfClass:NSString.class] && ([warning hasPrefix:@"-W"] || [warning isEqual:@"-w"]))
            [flags addObject:warning];
    }
    NSString *prefix = config[@"prefixHeader"];
    if ([prefix isKindOfClass:NSString.class] && prefix.length)
        [flags addObject:[NSString stringWithFormat:@"-include %@", DXMakeEscaped(prefix)]];
    for (NSString *forced in config[@"forcedIncludes"])
        if ([forced isKindOfClass:NSString.class] && forced.length)
            [flags addObject:[NSString stringWithFormat:@"-include %@", DXMakeEscaped(forced)]];
    if (flags.count) [lines addObject:[NSString stringWithFormat:@"%@_CFLAGS = %@", safe, [flags componentsJoinedByString:@" "]]];

    NSArray *frameworks = config[@"frameworks"];
    if (frameworks.count) [lines addObject:[NSString stringWithFormat:@"%@_FRAMEWORKS = %@", safe, [frameworks componentsJoinedByString:@" "]]];
    NSArray *libraries = config[@"libraries"];
    if (libraries.count) [lines addObject:[NSString stringWithFormat:@"%@_LIBRARIES = %@", safe, [libraries componentsJoinedByString:@" "]]];
    if (installName.length) [lines addObject:[NSString stringWithFormat:@"%@_LDFLAGS = -install_name %@", safe, installName]];
    [lines addObject:@""];
    [lines addObject:@"include $(THEOS)/makefiles/tweak.mk"];
    return [lines componentsJoinedByString:@"\n"];
}

#pragma mark 源码复制

static BOOL DXCopyProject(NSString *source, NSString *destination, NSError **error) {
    NSFileManager *fm = NSFileManager.defaultManager;
    if (![fm createDirectoryAtPath:destination withIntermediateDirectories:YES attributes:nil error:error]) return NO;
    NSArray *skip = @[@".git", @".svn", @".theos", @".build", @"build", @"DerivedData", @"packages", @"node_modules", @"__pycache__"];
    NSDirectoryEnumerator *e = [fm enumeratorAtPath:source];
    for (NSString *relative in e) {
        if ([relative hasPrefix:@"._"] || [relative.lastPathComponent isEqualToString:@".DS_Store"]) continue;
        NSArray *parts = [relative pathComponents];
        BOOL skipped = NO;
        for (NSString *part in parts) if ([skip containsObject:part]) { skipped = YES; break; }
        if (skipped) { [e skipDescendants]; continue; }
        NSString *from = [source stringByAppendingPathComponent:relative];
        NSString *to = [destination stringByAppendingPathComponent:relative];
        BOOL isDir = NO;
        if (![fm fileExistsAtPath:from isDirectory:&isDir]) continue;
        if (isDir) {
            [fm createDirectoryAtPath:to withIntermediateDirectories:YES attributes:nil error:nil];
        } else {
            [fm createDirectoryAtPath:to.stringByDeletingLastPathComponent withIntermediateDirectories:YES attributes:nil error:nil];
            [fm removeItemAtPath:to error:nil];
            if (![fm copyItemAtPath:from toPath:to error:nil]) {
                if (error) *error = [NSError errorWithDomain:@"Dylix.Build" code:2 userInfo:@{NSLocalizedDescriptionKey:
                    [NSString stringWithFormat:@"复制源码失败：%@", relative]}];
                return NO;
            }
        }
    }
    return YES;
}

#pragma mark - 构建入口

- (void)build {
    if (TMCBuildRunning) {
        if (self.statusTextHandler) self.statusTextHandler(@"已有构建正在执行，请等待当前任务完成。");
        return;
    }
    self.cancelRequested = NO;
    TMCBuildRunning = YES;
    self.hasBuilt = NO;
    self.lastPackage = nil;
    self.lastReport = nil;
    self.liveTail = [NSMutableString string];
    TFScreenAwakeSet(@"build", YES);
    if (self.statusTextHandler) self.statusTextHandler(@"准备子进程工具链（Theos / OLLVM / Swift）…");

    NSString *documents = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    NSString *buildDir = [documents stringByAppendingPathComponent:[@"Build-" stringByAppendingString:NSUUID.UUID.UUIDString]];
    self.lastBuild = buildDir;
    NSError *error = nil;
    if (![NSFileManager.defaultManager createDirectoryAtPath:buildDir withIntermediateDirectories:YES attributes:nil error:&error]) {
        [self finishWithReport:@{@"success": @NO, @"packageError": [@"创建构建目录失败：" stringByAppendingString:error.localizedDescription ?: @""]}];
        return;
    }
    [[NSJSONSerialization dataWithJSONObject:@{@"startedAt": @(NSDate.date.timeIntervalSince1970)} options:0 error:nil]
        writeToFile:[buildDir stringByAppendingPathComponent:@".build-in-progress.json"] atomically:YES];

    NSTimeInterval startedAt = NSDate.date.timeIntervalSince1970;
    NSTimeInterval startedUptime = NSProcessInfo.processInfo.systemUptime;
    NSString *logPath = [buildDir stringByAppendingPathComponent:@"build.log"];

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        FILE *log = fopen(logPath.fileSystemRepresentation, "w+");
        if (!log) {
            dispatch_async(dispatch_get_main_queue(), ^{ [self finishWithReport:@{@"success": @NO, @"packageError": @"无法创建 build.log"}]; });
            return;
        }
        DXLog(log, @"BUILD STARTED — %s\n", NSDate.date.description.UTF8String);
        DXLog(log, @"调度方式：子进程 Theos（make / clang / ldid / dpkg-deb）\n");

        // 1) 工程目录
        NSString *projectDirectory = self.importedProject;
        NSString *temporaryProject = nil;
        if (!projectDirectory.length) {
            // --self-test / 空项目：生成一个最小工程
            temporaryProject = [buildDir stringByAppendingPathComponent:@"Project"];
            [NSFileManager.defaultManager createDirectoryAtPath:temporaryProject withIntermediateDirectories:YES attributes:nil error:nil];
            NSString *source = self.importedSource;
            if (!source.length) {
                source = [temporaryProject stringByAppendingPathComponent:@"Smoke.m"];
                [@"#import <Foundation/Foundation.h>\n@interface DylixSmoke : NSObject\n-(NSString*)message;\n@end\n@implementation DylixSmoke\n-(NSString*)message { return @\"Built with Theos subprocess\"; }\n@end\n"
                    writeToFile:source atomically:YES encoding:NSUTF8StringEncoding error:nil];
            }
            if (source.length) {
                NSString *name = source.lastPathComponent;
                NSString *dest = [temporaryProject stringByAppendingPathComponent:name];
                [NSFileManager.defaultManager copyItemAtPath:source toPath:dest error:nil];
            }
            [@"{\"name\":\"DylixSmoke\",\"sources\":[\"Smoke.m\"],\"package\":false}" writeToFile:[temporaryProject stringByAppendingPathComponent:@"MobileCompiler.json"] atomically:YES encoding:NSUTF8StringEncoding error:nil];
            projectDirectory = temporaryProject;
        }

        NSDictionary *config = TMCEffectiveBuildOptions(DylixCompilerProjectConfig(projectDirectory), NSUserDefaults.standardUserDefaults);
        NSArray *sources = DylixCompilerSourcePaths(projectDirectory);
        if (!sources.count) {
            NSError *noSources = [NSError errorWithDomain:@"Dylix.Build" code:3 userInfo:@{NSLocalizedDescriptionKey: @"工程里没有可用源码（.m/.mm/.x/.xm/.c/.cpp/.swift）。"}];
            [self completeBuild:@{} log:log buildDir:buildDir startedAt:startedAt startedUptime:startedUptime error:noSources tail:self.liveTail];
            return;
        }

        // 2) 工具链
        NSString *toolchain = DXExistingToolchainRoot();
        if (!toolchain) {
            NSError *missing = [NSError errorWithDomain:@"Dylix.Build" code:4 userInfo:@{NSLocalizedDescriptionKey:
                @"App 内没有找到工具链（Toolchain/theos-full/makefiles/common.mk）。请安装包含完整 Theos / OLLVM 的 work3 发行包。"}];
            [self completeBuild:@{} log:log buildDir:buildDir startedAt:startedAt startedUptime:startedUptime error:missing tail:self.liveTail];
            return;
        }
        NSString *theos = DXTheosRoot(toolchain);
        NSArray<NSString *> *sdks = DXSDKDirectories(toolchain, theos);
        // 工具链体检放在最前面：后面 make 的每一条 recipe 失败都可能是这里缺一件。
        DXToolchainPreflight(toolchain, log);
        // [T-build-env-audit] Parent-process audit goes into build.log, not the
        // console: when a spawn is refused, the first question is always "what
        // uid/entitlement is the parent running with, and does that toolchain
        // live under the app bundle (exec allowed) or the data container (exec
        // only with platform-application / TrollStore)?".
        {
            NSString *bundlePath = NSBundle.mainBundle.bundlePath;
            BOOL inBundle = [toolchain hasPrefix:bundlePath];
            // 沙盒探测：能读到容器外的 /var/mobile 目录，说明进程拿到了
            // no-sandbox（TrollStore 的 platform-application 签名就是这样）；
            // 读不到则 spawn 出去的子进程大概率会 EPERM —— 这一行是排查
            // "工具链都在、就是一编译就失败" 的第一条证据。
            BOOL outsideSandbox = access("/var/mobile/Library/Preferences", R_OK) == 0;
            BOOL rootOwned = getuid() == 0;
            DXLog(log, @"parent: uid=%u euid=%u pid=%d root=%d no-sandbox=%d bundle=%@ toolchain=%@ (%@)\n",
                  (unsigned)getuid(), (unsigned)geteuid(), (int)getpid(),
                  rootOwned ? 1 : 0, outsideSandbox ? 1 : 0,
                  bundlePath.lastPathComponent, toolchain.lastPathComponent,
                  inBundle ? @"app bundle" : @"data container → exec needs platform-application");
            if (!outsideSandbox) {
                DXLog(log, @"[warn] 进程看起来仍在沙盒里：子进程 exec 与 rootfs 外的读写可能被拒。"
                            "work3 需要 TrollStore（TSPreAppliedExploitType=2）或越狱环境安装。\n");
            }
        }
        NSString *requestedSDK = [config[@"sdkVersion"] isKindOfClass:NSString.class]
            ? config[@"sdkVersion"]
            : ([[NSUserDefaults standardUserDefaults] stringForKey:@"StudioSDKVersion"] ?: @"16.5");
        NSString *sdk = DXSelectSDK(sdks, requestedSDK);
        if (!theos || !sdk) {
            NSString *why = !theos ? @"Theos makefiles 缺失" : @"iPhoneOS SDK 缺失（工具链 sdks/ 目录为空）";
            NSError *missing = [NSError errorWithDomain:@"Dylix.Build" code:5 userInfo:@{NSLocalizedDescriptionKey:
                [NSString stringWithFormat:@"工具链不完整：%@。请重新安装 work3 或到工具链页修复。", why]}];
            [self completeBuild:@{} log:log buildDir:buildDir startedAt:startedAt startedUptime:startedUptime error:missing tail:self.liveTail];
            return;
        }
        NSString *sdkVersion = [[sdk.lastPathComponent stringByReplacingOccurrencesOfString:@"iPhoneOS" withString:@""] stringByReplacingOccurrencesOfString:@".sdk" withString:@""];
        NSString *minimum = [config[@"deploymentTarget"] isKindOfClass:NSString.class] ? config[@"deploymentTarget"] : @"15.0";
        // 最低版本不能高于 SDK 版本，否则 Theos 会拒绝。
        // 以前越界时直接回退成 15.0：用户明明填 17.0，产物却悄悄按 15.0 部署目标编，
        // 而且日志里看不出来。正确做法是夹到当前 SDK 版本。
        if ([minimum compare:sdkVersion options:NSNumericSearch] == NSOrderedDescending) {
            DXLog(log, @"[warn] deploymentTarget=%@ 高于 SDK %@，改按 %@ 构建\n",
                  minimum, sdkVersion, sdkVersion);
            minimum = sdkVersion;
        }
        NSString *cpu = [config[@"cpuArchitecture"] isEqual:@"arm64e"] ? @"arm64e" : @"arm64";
        NSString *product = [config[@"productName"] isKindOfClass:NSString.class] ? config[@"productName"]
                          : [config[@"name"] isKindOfClass:NSString.class] ? config[@"name"] : @"DylixProduct";
        NSArray *schemes = [config[@"packageSchemes"] isKindOfClass:NSArray.class] ? config[@"packageSchemes"] : @[@"rootless"];
        NSString *primaryScheme = [config[@"packageScheme"] isKindOfClass:NSString.class] ? config[@"packageScheme"] : schemes.firstObject ?: @"rootless";

        DXLog(log, @"toolchain=%s\nTHEOS=%s\nSDK=%s (%s)\nARCHS=%s · 最低 %s · scheme=%s\n",
              toolchain.UTF8String, theos.UTF8String, sdk.lastPathComponent.UTF8String, sdkVersion.UTF8String,
              cpu.UTF8String, minimum.UTF8String, primaryScheme.UTF8String);
        NSDictionary *env = [self environmentForToolchain:toolchain theos:theos sdk:sdk];
        DXEnsureTheosScriptPrefixes(theos, NSBundle.mainBundle.bundlePath, log);
        // SHELL 必须是真实存在的 shell：GNU make 用它跑每一条 recipe。
        // iOS 上没有 /bin/sh、也没有 /bin/bash，所以只能从工具链里取。
        NSString *bash = DXFindTool(toolchain, @[@"helpers/bash",
                                                @"ios-tools/usr/bin/bash",
                                                @"theos-root/usr/bin/bash",
                                                @"theos-root/bin/bash"]);
        if (!bash) bash = @"/bin/sh";
        NSString *make = DXFindTool(toolchain, @[@"theos-root/usr/bin/make", @"ios-tools/usr/bin/make",
                                                 @"theos-root/bin/make", @"ios-tools/bin/make"]);
        if (!make) make = @"/usr/bin/make";
        // 工具链到位与否一次写清楚：以前 make/ldid 缺失时只会在 make 的第一条
        // recipe 里冒一句 "No such file"，看不出是安装包不完整还是路径找错。
        DXLog(log, @"tools: make=%@ bash=%@ ldid=%@ perl=%@ dpkg-deb=%@\n",
              make.lastPathComponent, bash.lastPathComponent,
              DXFindTool(toolchain, @[@"theos-root/usr/bin/ldid", @"ios-tools/usr/bin/ldid"]) ?: @"(缺)",
              DXFindTool(toolchain, @[@"helpers/perl", @"ios-tools/usr/bin/perl", @"theos-root/usr/bin/perl"]) ?: @"(缺)",
              DXFindTool(toolchain, @[@"ios-tools/usr/bin/dpkg-deb", @"theos-root/usr/bin/dpkg-deb"]) ?: @"(缺)");

        [self progress:@"复制工程到构建目录…" fraction:0.05];

        // 3) 复制工程（Theos 在副本里生成 .theos，不污染用户目录）
        NSString *work = [buildDir stringByAppendingPathComponent:@"TheosProject"];
        NSError *copyError = nil;
        if (!DXCopyProject(projectDirectory, work, &copyError)) {
            [self completeBuild:@{} log:log buildDir:buildDir startedAt:startedAt startedUptime:startedUptime error:copyError tail:self.liveTail];
            return;
        }
        // 相对源码路径（原工程 → 副本保持同一相对路径）
        NSMutableArray<NSString *> *relativeSources = [NSMutableArray array];
        for (NSString *source in sources) {
            NSString *relative = [source substringFromIndex:MIN(source.length, projectDirectory.length + 1)];
            if ([NSFileManager.defaultManager fileExistsAtPath:[work stringByAppendingPathComponent:relative]])
                [relativeSources addObject:relative];
        }
        if (!relativeSources.count) {
            NSError *copyMissing = [NSError errorWithDomain:@"Dylix.Build" code:6 userInfo:@{NSLocalizedDescriptionKey: @"源码复制后缺失，无法生成 Makefile。"}];
            [self completeBuild:@{} log:log buildDir:buildDir startedAt:startedAt startedUptime:startedUptime error:copyMissing tail:self.liveTail];
            return;
        }

        // 4) 构建一次（主包类型），随后按每种包类型复用同一个 dylib。
        NSMutableArray<NSDictionary *> *commands = [NSMutableArray array];
        NSMutableArray<NSString *> *named = [NSMutableArray array];
        NSMutableArray<NSDictionary *> *packages = [NSMutableArray array];
        NSString *builtDylib = nil;
        NSString *packageError = nil;
        BOOL overall = YES;

        NSString *installName = [primaryScheme isEqual:@"roothide"]
            ? [NSString stringWithFormat:@"@loader_path/.jbroot/Library/MobileSubstrate/DynamicLibraries/%@.dylib", product]
            : [NSString stringWithFormat:@"@rpath/%@.dylib", product];
        // [T-build-multischeme-note] 只编译一次，LC_ID_DYLIB 里写的是 primaryScheme
        // 那套 install_name。若同时勾了 roothide 和 rootless，另一个包的 dylib
        // 仍带主方案的 install_name（加载走 filter plist 的绝对路径，一般不影响
        // 运行，但 reexport/link_name 查询会对不上）。这里如实记进日志。
        if (schemes.count > 1) {
            DXLog(log, @"[warn] 勾选了 %lu 种包类型，只按 %@ 的 install_name 编译一次：%@\n",
                  (unsigned long)schemes.count, primaryScheme, installName);
        }
        NSString *makefile = DXMakefileForProduct(product, relativeSources, config, sdkVersion, minimum, cpu, primaryScheme, installName);
        [makefile writeToFile:[work stringByAppendingPathComponent:@"Makefile"] atomically:YES encoding:NSUTF8StringEncoding error:nil];

        // Swift 源码需要 swiftc：缺了就明确报错，不要让 make 抛一句 not found。
        BOOL hasSwift = NO;
        for (NSString *relative in relativeSources) if ([relative.pathExtension.lowercaseString isEqual:@"swift"]) hasSwift = YES;
        NSString *swiftc = [toolchain stringByAppendingPathComponent:@"swift-toolchain/usr/bin/swiftc"];
        BOOL swiftReady = [[NSFileManager defaultManager] isExecutableFileAtPath:swiftc];
        if (hasSwift && !swiftReady) {
            NSError *swiftError = [NSError errorWithDomain:@"Dylix.Build" code:7 userInfo:@{NSLocalizedDescriptionKey:
                @"工程含 .swift 源码，但工具链里没有 swiftc。请在“工具 → 工具链”里安装 Swift 6.4.3 组件后再构建。"}];
            [self completeBuild:@{} log:log buildDir:buildDir startedAt:startedAt startedUptime:startedUptime error:swiftError tail:self.liveTail];
            return;
        }

        [self progress:[NSString stringWithFormat:@"编译（%@）…", primaryScheme] fraction:0.12];
        NSMutableArray *args = [NSMutableArray arrayWithObjects:@"-C", work, @"DEBUG=0", @"FINALPACKAGE=1",
            [NSString stringWithFormat:@"SHELL=%@", bash],
            [NSString stringWithFormat:@"THEOS=%@", theos],
            [NSString stringWithFormat:@"SYSROOT=%@", sdk], nil];
        NSDate *t0 = [NSDate date];
        NSError *launchError = nil;
        int rc = DXRunProcess(make, args, env, work, log, ^BOOL { return self.cancelRequested; }, self.liveTail, &launchError);
        NSString *commandText = [NSString stringWithFormat:@"make -C %@ THEOS=%@ SYSROOT=%@ SHELL=%@", work, theos, sdk, bash];
        [commands addObject:@{@"command": commandText, @"exit": @(rc), @"stage": @"build", @"scheme": primaryScheme}];
        DXLog(log, @"make exit=%d（%.1f 秒）\n", rc, -[t0 timeIntervalSinceNow]);
        if (launchError) {
            overall = NO;
            packageError = launchError.localizedDescription;
        } else if (rc != 0) {
            overall = NO;
            packageError = [NSString stringWithFormat:@"Theos 编译失败（make exit=%d）。请查看 build.log 中的 error: 行。", rc];
        } else {
            // 找刚生成的 dylib
            NSString *objRoot = [work stringByAppendingPathComponent:@".theos"];
            NSMutableArray<NSString *> *found = [NSMutableArray array];
            NSDirectoryEnumerator *en = [NSFileManager.defaultManager enumeratorAtPath:objRoot];
            for (NSString *rel in en) {
                if (![rel.pathExtension.lowercaseString isEqualToString:@"dylib"]) continue;
                [found addObject:[objRoot stringByAppendingPathComponent:rel]];
            }
            NSString *newest = nil;
            NSDate *newestDate = [NSDate distantPast];
            for (NSString *path in found) {
                NSDate *date = [NSFileManager.defaultManager attributesOfItemAtPath:path error:nil][NSFileModificationDate];
                if (date && [date compare:newestDate] == NSOrderedDescending) { newestDate = date; newest = path; }
            }
            if (!newest) {
                overall = NO;
                packageError = @"make 成功但 .theos 里没有找到 dylib 产物。";
            } else {
                builtDylib = newest;
                DXLog(log, @"dylib：%s\n", newest.lastPathComponent.UTF8String);
            }
        }

        if (overall && builtDylib.length) {
            // 5) 补 ad-hoc 签名
            NSString *ldid = DXFindTool(toolchain, @[@"theos-root/usr/bin/ldid", @"ios-tools/usr/bin/ldid"]);
            if (ldid && !self.cancelRequested) {
                [self progress:@"签名动态库（ldid -S）…" fraction:0.35];
                NSMutableString *tail = [NSMutableString string];
                int rc = DXRunProcess(ldid, @[@"-S", builtDylib], env, work.stringByDeletingLastPathComponent, log,
                                      ^BOOL { return self.cancelRequested; }, tail, NULL);
                DXLog(log, @"ldid -S exit=%d\n", rc);
            }
            // 6) 输出命名 + 打包
            NSError *namingError = nil;
            NSString *debPattern = config[@"outputPattern-deb"] ?: TMCDefaultOutputPattern(@"deb");
            NSString *dylibPattern = [config[@"exportDylib"] boolValue] ? (config[@"outputPattern-dylib"] ?: @"DylixProduct") : @"{product}";
            NSDictionary *namingContext = TMCOutputContext(projectDirectory, product, [NSDate date]);
            NSString *dylibName = TMCOutputFilename(dylibPattern, @"dylib", namingContext, &namingError);
            NSString *debName = TMCOutputFilename(debPattern, @"deb", namingContext, &namingError);
            if (!dylibName || !debName) {
                overall = NO;
                packageError = namingError.localizedDescription ?: @"输出文件名无效";
            } else {
                NSString *copy = [buildDir stringByAppendingPathComponent:dylibName];
                NSError *copyErr = nil;
                [[NSFileManager defaultManager] removeItemAtPath:copy error:nil];
                if (![[NSFileManager defaultManager] copyItemAtPath:builtDylib toPath:copy error:&copyErr]) {
                    overall = NO;
                    packageError = [NSString stringWithFormat:@"导出 dylib 失败：%@", copyErr.localizedDescription];
                } else {
                    [named addObject:dylibName];
                    DXLog(log, @"导出 dylib：%s\n", dylibName.UTF8String);
                    NSData *dylibData = [NSData dataWithContentsOfFile:copy];
                    NSError *signError = nil;
                    if (dylibData && !TMCValidateDylibSignature(dylibData, &signError)) {
                        // Theos 的 clang 通常会带 -adhoc_codesign；没有就再补签一次。
                        NSMutableString *tail = [NSMutableString string];
                        DXRunProcess(ldid, @[@"-S", copy], env, work, log, ^BOOL { return self.cancelRequested; }, tail, NULL);
                        dylibData = [NSData dataWithContentsOfFile:copy];
                        if (!TMCValidateDylibSignature(dylibData, &signError)) {
                            overall = NO;
                            packageError = [NSString stringWithFormat:@"dylib 签名无效：%@", signError.localizedDescription];
                        }
                    }
                    // 7) 组 deb
                    NSArray *packageSchemes = [config[@"package"] boolValue] ? (schemes.count ? schemes : @[primaryScheme]) : @[];
                    BOOL hasControl = [[NSFileManager defaultManager] fileExistsAtPath:[work stringByAppendingPathComponent:@"control"]];
                    NSMutableArray *plists = [NSMutableArray array];
                    for (NSString *file in [[NSFileManager defaultManager] contentsOfDirectoryAtPath:work error:nil])
                        if ([file.pathExtension.lowercaseString isEqualToString:@"plist"]
                            && ![file isEqualToString:@"Info.plist"]) [plists addObject:file];
                    // 过滤 plist 的约定名是 <product>.plist；否则取「唯一那个」。
                    // 以前要求 plists.count == 1，工程里多带一个 plist 就会静默
                    // 回落成自动生成的包信息，用户自己的 control / Filter 全丢掉。
                    NSString *filterName = nil;
                    NSString *preferredPlist = [product stringByAppendingPathExtension:@"plist"];
                    if ([plists containsObject:preferredPlist]) filterName = preferredPlist;
                    else if (plists.count == 1) filterName = plists.firstObject;
                    BOOL resourced = hasControl && filterName.length;
                    if (hasControl && !filterName.length) {
                        DXLog(log, @"[warn] 有 control 但找不到过滤 plist（%lu 个候选），改用自动生成包信息\n",
                              (unsigned long)plists.count);
                    }
                    for (NSString *scheme in packageSchemes) {
                        if (self.cancelRequested) { overall = NO; packageError = @"构建已取消"; break; }
                        NSString *variantName = schemes.count > 1
                            ? TMCVariantOutputFilename(debPattern, @"deb", namingContext, packageSchemes, scheme, &namingError)
                            : debName;
                        if (!variantName) { packageError = namingError.localizedDescription; break; }
                        NSData *deb = nil;
                        NSError *pkgError = nil;
                        NSData *image = [NSData dataWithContentsOfFile:copy];
                        if (resourced) {
                            NSString *control = [NSString stringWithContentsOfFile:[work stringByAppendingPathComponent:@"control"] encoding:NSUTF8StringEncoding error:nil];
                            NSData *filter = [NSData dataWithContentsOfFile:[work stringByAppendingPathComponent:filterName]];
                            if (control.length && filter.length) {
                                deb = TMCDebPackageWithResources(image, product, filter, TMCControlForScheme(control, scheme), work, scheme, config, &pkgError);
                            } else {
                                pkgError = [NSError errorWithDomain:@"Dylix.Build" code:8 userInfo:@{NSLocalizedDescriptionKey:
                                    @"工程的 control 或过滤 plist 读取失败，无法打包。"}];
                            }
                        } else {
                            deb = TMCDebPackageForProject(image, product, @"com.example.target", scheme, work, config, &pkgError);
                        }
                        if (!deb) {
                            overall = NO;
                            packageError = pkgError.localizedDescription ?: @"打包失败";
                            break;
                        }
                        NSString *debPath = [buildDir stringByAppendingPathComponent:variantName];
                        if (![deb writeToFile:debPath options:NSDataWritingAtomic error:&pkgError]) {
                            overall = NO;
                            packageError = pkgError.localizedDescription ?: @"写入 deb 失败";
                            break;
                        }
                        self.lastPackage = debPath;
                        NSString *artifactName = schemes.count > 1 ? variantName : variantName;
                        [named addObject:artifactName];
                        [packages addObject:@{@"name": artifactName, @"bytes": @(deb.length), @"scheme": scheme}];
                        DXLog(log, @"打包：%s（%lu 字节，%@）\n", artifactName.UTF8String, (unsigned long)deb.length, scheme);
                    }
                }
            }
        }

        if (self.cancelRequested) { overall = NO; if (!packageError) packageError = @"构建已取消"; }
        NSDictionary *report = @{
            @"success": @(overall),
            @"commands": commands,
            @"packages": packages,
            @"namedArtifacts": named,
            @"package": packages.firstObject ?: @{},
            @"packageError": packageError ?: @"",
            @"toolchain": @{@"root": toolchain, @"theos": theos, @"sdk": sdk, @"scheme": @"subprocess"},
            @"runtimeVerified": @NO,
            @"checkpoint": @"none",
            @"startedAt": @(startedAt),
            @"finishedAt": @(NSDate.date.timeIntervalSince1970),
            @"durationSeconds": @(NSProcessInfo.processInfo.systemUptime - startedUptime),
        };
        [self completeBuild:report log:log buildDir:buildDir startedAt:startedAt startedUptime:startedUptime error:nil tail:self.liveTail];
    });
}

#pragma mark - 完成

- (void)progress:(NSString *)label fraction:(double)fraction {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (self.statusTextHandler) self.statusTextHandler(label);
        if (self.buildProgress) self.buildProgress(label, fraction);
    });
}

- (void)finishWithReport:(NSDictionary *)report {
    self.lastReport = report;
    self.hasBuilt = NO;
    TMCBuildRunning = NO;
    TFScreenAwakeSet(@"build", NO);
    if (self.statusTextHandler) self.statusTextHandler(report[@"packageError"] ?: @"构建失败");
    if (self.buildCompletion) self.buildCompletion([report[@"success"] boolValue]);
}

- (void)completeBuild:(NSDictionary *)report
                   log:(FILE *)log
              buildDir:(NSString *)buildDir
             startedAt:(NSTimeInterval)startedAt
         startedUptime:(NSTimeInterval)startedUptime
                 error:(NSError *)error
                  tail:(NSString *)tail {
    NSMutableDictionary *final = [report mutableCopy] ?: [NSMutableDictionary dictionary];
    if (error) {
        final[@"success"] = @NO;
        final[@"packageError"] = error.localizedDescription ?: @"未知错误";
    }
    if (!final[@"startedAt"]) final[@"startedAt"] = @(startedAt);
    if (!final[@"finishedAt"]) final[@"finishedAt"] = @(NSDate.date.timeIntervalSince1970);
    if (!final[@"durationSeconds"]) final[@"durationSeconds"] = @(NSProcessInfo.processInfo.systemUptime - startedUptime);
    BOOL success = [final[@"success"] boolValue];
    if (error) DXLog(log, @"BUILD FAILED — %s\n", error.localizedDescription.UTF8String);
    // 失败时把输出末尾附进 report，UI 可直接显示
    if (!success && tail.length) {
        NSString *trimmed = tail.length > 4000 ? [tail substringFromIndex:tail.length - 4000] : tail;
        final[@"outputTail"] = trimmed;
        if (!final[@"packageError"] || [final[@"packageError"] length] < 20) {
            final[@"packageError"] = [NSString stringWithFormat:@"构建失败。日志末尾：\n%@", trimmed];
        }
    }
    DXLog(log, @"%s · 耗时 %.2f 秒\n", success ? "构建成功" : "构建失败", [final[@"durationSeconds"] doubleValue]);
    NSData *json = [NSJSONSerialization dataWithJSONObject:final options:NSJSONWritingPrettyPrinted error:nil];
    [json writeToFile:[buildDir stringByAppendingPathComponent:@"report.json"] atomically:YES];
    if (log) fclose(log);
    dispatch_async(dispatch_get_main_queue(), ^{
        self.lastReport = final;
        self.hasBuilt = NO;
        TMCBuildRunning = NO;
        TFScreenAwakeSet(@"build", NO);
        if (self.statusTextHandler) {
            self.statusTextHandler(success ? [NSString stringWithFormat:@"构建成功 · %lu 个源码\n日志与产物已保存，可导出完整文件。", (unsigned long)[final[@"commands"] count]]
                                           : (final[@"packageError"] ?: @"构建失败"));
        }
        if (self.buildCompletion) self.buildCompletion(success);
    });
}

@end

#import "../../../DylixCore/DocumentPresentation.h"
#import "TFAIBinary.h"
#import "../../../DylixFeatures/Reverse/TFAIClassDump.h"
#import "../../../DylixFeatures/Reverse/TFAIClassDumpExecution.h"
#import <mach-o/loader.h>
#import <mach-o/fat.h>
#import <mach-o/nlist.h>
#import <CommonCrypto/CommonDigest.h>
#import <dlfcn.h>
#import <signal.h>
#import <spawn.h>
#import <sys/wait.h>
#import <unistd.h>
#import <fcntl.h>
#import <errno.h>
#import <TargetConditionals.h>
static NSError *Err(NSString *s){return [NSError errorWithDomain:@"TweakForge.Binary" code:1 userInfo:@{NSLocalizedDescriptionKey:s}];}
static id Fail(NSError **e,NSString *s){if(e)*e=Err(s);return nil;}
static NSData *DecodeHex(NSString *source,BOOL key,NSError **error){
 NSString *field=key?@"key_hex":@"file_offset/byte_count 所选内容";NSString *hint=key?@"请核对已知 XOR 密钥；使用成对十六进制字节，如 00 或 0x00，勿填写普通文本或猜测密钥。":@"encoding=hex 要求文件内存放十六进制文本，并非任意机器码；请核对切片内文件偏移和精确字节长度，排除末尾 NUL。没有编码依据时继续 symbols/strings/disassemble 分析。";
 if(![source isKindOfClass:NSString.class])return Fail(error,[NSString stringWithFormat:@"%@ 不是 ASCII 十六进制文本。%@",field,hint]);
 NSMutableString *hex=[NSMutableString new];for(NSString *part in [source componentsSeparatedByCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet]){if(!part.length)continue;NSString *token=([part hasPrefix:@"0x"]||[part hasPrefix:@"0X"])?[part substringFromIndex:2]:part;if(!token.length||token.length%2)return Fail(error,[NSString stringWithFormat:@"%@ 的十六进制字节未成对。%@",field,hint]);[hex appendString:token];}
 if(!hex.length||(key&&hex.length>128))return Fail(error,[NSString stringWithFormat:@"%@ %@。%@",field,key?@"应为 1–64 字节":@"为空",hint]);
 NSRange invalid=[hex rangeOfCharacterFromSet:[[NSCharacterSet characterSetWithCharactersInString:@"0123456789abcdefABCDEF"] invertedSet]];if(invalid.location!=NSNotFound)return Fail(error,[NSString stringWithFormat:@"%@ 在规范化后第 %lu 个字符出现非十六进制内容。%@",field,(unsigned long)invalid.location+1,hint]);
 NSMutableData *bytes=[NSMutableData new];for(NSUInteger i=0;i<hex.length;i+=2){unsigned value=0;[[NSScanner scannerWithString:[hex substringWithRange:NSMakeRange(i,2)]] scanHexInt:&value];uint8_t byte=value;[bytes appendBytes:&byte length:1];}return bytes;
}
static BOOL Range(NSUInteger total,uint64_t off,uint64_t len){return off<=total&&len<=total-off;}
static BOOL UUID(id s){return [s isKindOfClass:NSString.class]&&[[NSUUID alloc]initWithUUIDString:s];}
static NSString *Root(void){return [NSSearchPathForDirectoriesInDomains(NSApplicationSupportDirectory,NSUserDomainMask,YES).firstObject stringByAppendingPathComponent:@"TweakForgeAI/Binaries"];}
static NSString *Digest(NSData *d){unsigned char b[32];CC_SHA256(d.bytes,(CC_LONG)d.length,b);NSMutableString *s=[NSMutableString new];for(int i=0;i<32;i++)[s appendFormat:@"%02x",b[i]];return s;}
static NSString *Hex(uint64_t n){return [NSString stringWithFormat:@"0x%llx",(unsigned long long)n];}
static BOOL Intersects(uint64_t a,uint64_t n,NSArray *crypt);
static NSDictionary *Branch(uint32_t w,uint64_t pc);
static double Entropy(NSData *data,NSUInteger offset,NSUInteger length){NSUInteger counts[256]={0};if(!length||offset>data.length||length>data.length-offset)return 0;const uint8_t *p=data.bytes+offset;for(NSUInteger i=0;i<length;i++)counts[p[i]]++;double e=0;for(NSUInteger i=0;i<256;i++)if(counts[i]){double q=(double)counts[i]/length;e-=q*log2(q);}return e;}

// work3：反汇编也走子进程工具链（llvm-mc），不再 dlopen 进程内 libLLVM。
// 读子进程输出，带总超时。反汇编工具卡住（大二进制、损坏输入）时，
// 以前这里是阻塞 read，调用线程会一直挂到 App 被杀；超时后 SIGKILL 并返回已读部分。
static NSData *TFReadTimed(int fd, pid_t pid, int timeoutSeconds) {
    NSMutableData *out = [NSMutableData data];
    NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:(NSTimeInterval)timeoutSeconds];
    char buf[4096];
    for (;;) {
        fd_set set; FD_ZERO(&set); FD_SET(fd, &set);
        NSTimeInterval remain = [deadline timeIntervalSinceNow];
        if (remain <= 0) { kill(pid, SIGKILL); break; }
        struct timeval tv;
        tv.tv_sec = (time_t)remain;
        tv.tv_usec = (suseconds_t)((remain - (NSTimeInterval)tv.tv_sec) * 1e6);
        int ready = select(fd + 1, &set, NULL, NULL, &tv);
        if (ready < 0) { if (errno == EINTR) continue; break; }
        if (ready == 0) continue;
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n <= 0) break;
        [out appendBytes:buf length:(NSUInteger)n];
    }
    return out;
}

// [T-ai-toolchain-env] AI 侧（binary_inspect → llvm-mc / otool）原来直接继承
// App 的 environ：没有 DYLD_LIBRARY_PATH，工具链里的 llvm-mc 一旦依赖
// libLLVM-16.dylib 就会在 dyld 阶段失败，而编译链路（引擎）是带库路径的。
// 这里按引擎同样的规则拼一份环境，让「AI 调工具链」和「编译调工具链」一致。
static char **TFEnvironmentForToolchain(NSString *toolchain, NSUInteger *countOut) {
    NSMutableDictionary<NSString *, NSString *> *env = [NSMutableDictionary dictionaryWithDictionary:NSProcessInfo.processInfo.environment];
    NSMutableArray<NSString *> *libs = [NSMutableArray array];
    for (NSString *rel in @[@"theos-root/usr/lib", @"theos-root/usr/lib/llvm-16/lib",
                            @"ollvm/lib", @"ios-tools/usr/lib", @"swift-toolchain/usr/lib/swift"]) {
        NSString *path = [toolchain stringByAppendingPathComponent:rel];
        BOOL isDir = NO;
        if ([[NSFileManager defaultManager] fileExistsAtPath:path isDirectory:&isDir] && isDir) [libs addObject:path];
    }
    if (libs.count) {
        NSString *joined = [libs componentsJoinedByString:@":"];
        env[@"LD_LIBRARY_PATH"] = joined;
        env[@"DYLD_LIBRARY_PATH"] = joined;
    }
    env[@"TMPDIR"] = env[@"TMPDIR"] ?: (NSTemporaryDirectory() ?: @"/tmp");
    char **envp = calloc(env.count + 1, sizeof(char *));
    NSUInteger i = 0;
    for (NSString *key in env) {
        NSString *pair = [NSString stringWithFormat:@"%@=%@", key, env[key]];
        envp[i++] = strdup(pair.UTF8String ?: "");
    }
    envp[i] = NULL;
    if (countOut) *countOut = i;
    return envp;
}

static void TFFreeEnvironment(char **envp, NSUInteger count) {
    if (!envp) return;
    for (NSUInteger i = 0; i < count; i++) free(envp[i]);
    free(envp);
}

static NSString *TFToolchainRoot(void){
 NSMutableArray<NSString *> *candidates=[NSMutableArray arrayWithObject:[NSBundle.mainBundle.bundlePath stringByAppendingPathComponent:@"Toolchain"]];
 NSString *docs=NSSearchPathForDirectoriesInDomains(NSDocumentDirectory,NSUserDomainMask,YES).firstObject;
 if(docs.length){[candidates addObject:[docs stringByAppendingPathComponent:@"Dylix/Toolchain"]];[candidates addObject:[docs stringByAppendingPathComponent:@"Workbench/Toolchain"]];}
 for(NSString *root in candidates)if([NSFileManager.defaultManager fileExistsAtPath:[root stringByAppendingPathComponent:@"theos-full/makefiles/common.mk"]])return root;
 return nil;
}
static NSArray<NSString *> *TFLLVMMCDisassemble(NSData *bytes,NSError **error){
 NSString *tc=TFToolchainRoot();
 if(!tc){if(error)*error=[NSError errorWithDomain:@"Dylix.Tools" code:1 userInfo:@{NSLocalizedDescriptionKey:@"工具链未安装（Toolchain/theos-full 缺失）"}];return nil;}
 NSArray *rel=@[@"theos-root/usr/lib/llvm-16/bin/llvm-mc",@"ollvm/bin/llvm-mc",@"theos-root/usr/bin/llvm-mc",@"swift-toolchain/usr/bin/llvm-mc"];
 NSString *mc=nil;for(NSString *r in rel){NSString *p=[tc stringByAppendingPathComponent:r];if([NSFileManager.defaultManager isExecutableFileAtPath:p]){mc=p;break;}}
 if(!mc){if(error)*error=[NSError errorWithDomain:@"Dylix.Tools" code:2 userInfo:@{NSLocalizedDescriptionKey:@"工具链里没有 llvm-mc，无法反汇编"}];return nil;}
 NSMutableString *hex=[NSMutableString string];const uint8_t *p=bytes.bytes;
 for(NSUInteger i=0;i+4<=bytes.length;i+=4)[hex appendFormat:@"0x%02x 0x%02x 0x%02x 0x%02x\n",p[i],p[i+1],p[i+2],p[i+3]];
 NSString *tmp=[NSTemporaryDirectory() stringByAppendingPathComponent:[NSString stringWithFormat:@"dylix-disasm-%@.hex",NSUUID.UUID.UUIDString]];
 if(![hex writeToFile:tmp atomically:YES encoding:NSUTF8StringEncoding error:error])return nil;
 int fds[2];if(pipe(fds)!=0){if(error)*error=[NSError errorWithDomain:@"Dylix.Tools" code:3 userInfo:@{NSLocalizedDescriptionKey:@"无法创建反汇编管道"}];[[NSFileManager defaultManager] removeItemAtPath:tmp error:nil];return nil;}
 posix_spawn_file_actions_t actions;posix_spawn_file_actions_init(&actions);
 posix_spawn_file_actions_addopen(&actions,STDIN_FILENO,"/dev/null",O_RDONLY,0);
 posix_spawn_file_actions_adddup2(&actions,fds[1],STDOUT_FILENO);
 posix_spawn_file_actions_adddup2(&actions,fds[1],STDERR_FILENO);
 char *argv[]={(char *)mc.fileSystemRepresentation,"-disassemble","-triple=arm64-apple-ios",(char *)tmp.fileSystemRepresentation,NULL};
 if(fds[1]>STDERR_FILENO)posix_spawn_file_actions_addclose(&actions,fds[1]);
 posix_spawnattr_t attr;posix_spawnattr_init(&attr);
 short aflags=0;
#ifdef POSIX_SPAWN_CLOEXEC_DEFAULT
 aflags|=POSIX_SPAWN_CLOEXEC_DEFAULT;
#endif
#ifdef POSIX_SPAWN_SETPGROUP
 if(posix_spawnattr_setpgroup(&attr,0)==0)aflags|=POSIX_SPAWN_SETPGROUP;
#endif
 posix_spawnattr_setflags(&attr,aflags);
 NSUInteger envCount=0;char **envp=TFEnvironmentForToolchain(tc,&envCount);
 pid_t pid=0;int spawnStatus=posix_spawn(&pid,mc.fileSystemRepresentation,&actions,&attr,argv,envp);
 TFFreeEnvironment(envp,envCount);
 posix_spawnattr_destroy(&attr);
 posix_spawn_file_actions_destroy(&actions);close(fds[1]);
 if(spawnStatus!=0){close(fds[0]);[[NSFileManager defaultManager] removeItemAtPath:tmp error:nil];if(error)*error=[NSError errorWithDomain:@"Dylix.Tools" code:spawnStatus userInfo:@{NSLocalizedDescriptionKey:[NSString stringWithFormat:@"无法启动 llvm-mc（%d）",spawnStatus]}];return nil;}
 NSMutableData *out=[TFReadTimed(fds[0],pid,90) mutableCopy];
 close(fds[0]);int st=0;while(waitpid(pid,&st,0)==-1&&errno==EINTR){}
 [[NSFileManager defaultManager] removeItemAtPath:tmp error:nil];
 NSString *text=[[NSString alloc] initWithData:out encoding:NSUTF8StringEncoding]?:@"";
 NSMutableArray *lines=[NSMutableArray array];
 for(NSString *raw in [text componentsSeparatedByString:@"\n"]){NSString *line=[raw stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];if(!line.length)continue;if([line hasPrefix:@"."])continue;if([line containsString:@"error:"])continue;[lines addObject:line];}
 return lines;
}

static NSDictionary *ObfuscationScan(NSData *data,NSArray *sections,NSArray *crypt){
 NSMutableArray *findings=[NSMutableArray new];NSUInteger conditional=0,indirect=0,returns=0,instructions=0;
 for(NSDictionary *sec in sections)if([sec[@"executable"] boolValue]&&!Intersects([sec[@"offset"] unsignedLongLongValue],[sec[@"size"] unsignedLongLongValue],crypt)){NSUInteger off=[sec[@"offset"] unsignedIntegerValue],size=MIN((NSUInteger)[sec[@"size"] unsignedLongLongValue],4*1024*1024);if(!Range(data.length,off,size))continue;for(NSUInteger i=0;i+4<=size;i+=4){uint32_t w;memcpy(&w,(const uint8_t *)data.bytes+off+i,4);NSDictionary *b=Branch(w,[sec[@"address"] unsignedLongLongValue]+i);instructions++;if([b[@"conditional"] boolValue])conditional++;NSString *kind=b[@"branchKind"];if([kind hasPrefix:@"indirect"])indirect++;if([kind isEqual:@"return"])returns++;}}
 if(crypt.count)[findings addObject:@{@"kind":@"image_encryption",@"confidence":@"confirmed",@"severity":@"high",@"evidence":crypt,@"message":@"Mach-O 存在 LC_ENCRYPTION_INFO 加密范围；静态反编译不能还原这部分，需要可读取的解密副本或运行时证据。"}];
 if(instructions&&indirect>=2&&conditional>=8)[findings addObject:@{@"kind":@"dispatcher_like_control_flow",@"confidence":@"heuristic",@"severity":@"medium",@"evidence":@{@"instructions":@(instructions),@"conditionalBranches":@(conditional),@"indirectTransfers":@(indirect)},@"message":@"条件分支和间接跳转组合疑似控制流平坦化或自定义调度器；需继续用 CFG、函数级反汇编和受限轨迹确认。"}];
 if(instructions>64&&conditional*100/instructions>18)[findings addObject:@{@"kind":@"branch_density",@"confidence":@"heuristic",@"severity":@"low",@"evidence":@{@"instructions":@(instructions),@"conditionalBranches":@(conditional)},@"message":@"条件分支密度偏高，可能是 OLLVM/opaque predicate，也可能只是状态机代码，不能单凭此项认定混淆。"}];
 for(NSDictionary *sec in sections)if(![sec[@"executable"] boolValue]&&! [sec[@"zeroFill"] boolValue]){NSUInteger off=[sec[@"offset"] unsignedIntegerValue],size=MIN((NSUInteger)[sec[@"size"] unsignedLongLongValue],1024*1024);if(size>=256&&Range(data.length,off,size)&&!Intersects(off,size,crypt)){double e=Entropy(data,off,size);if(e>=7.5)[findings addObject:@{@"kind":@"high_entropy_data",@"confidence":@"heuristic",@"severity":@"medium",@"evidence":@{@"section":sec[@"name"]?:@"?",@"entropy":@(e),@"bytes":@(size)},@"message":@"数据节熵值较高，可能是压缩、加密或随机化资源；需定位引用和解码函数，不能直接当作密钥或明文。"}];}}
 NSString *confidence=findings.count&&[findings[0][@"confidence"] isEqual:@"confirmed"]?@"confirmed":(findings.count?@"heuristic":@"none");return @{@"findings":findings,@"confidence":confidence,@"metrics":@{@"instructions":@(instructions),@"conditionalBranches":@(conditional),@"indirectTransfers":@(indirect),@"returns":@(returns)},@"note":@"只读启发式证据扫描；不执行目标代码、不恢复未知密钥、不宣称完成通用解混淆。"};
}
static NSString *CStr(NSData *d,NSUInteger off,NSUInteger end){if(off>=end||end>d.length)return @"";const char *s=(const char *)d.bytes+off;NSUInteger n=strnlen(s,MIN(end-off,4096));if(n>=MIN(end-off,4096))return @"";return [[NSString alloc]initWithBytes:s length:n encoding:NSUTF8StringEncoding]?:@"";}
static BOOL Intersects(uint64_t a,uint64_t n,NSArray *crypt){for(NSDictionary *c in crypt){uint64_t b=[c[@"offset"] unsignedLongLongValue],m=[c[@"size"] unsignedLongLongValue];if(n&&m&&a<b+m&&b<a+n)return YES;}return NO;}
static NSData *Slice(NSData *d,NSUInteger wanted,NSError **e){if(d.length<4)return Fail(e,@"Mach-O 头过短");uint32_t magic;memcpy(&magic,d.bytes,4);if(magic==MH_MAGIC_64){if(wanted)return Fail(e,@"切片编号超出范围");return d;}BOOL fat64=magic==FAT_CIGAM_64;if(magic!=FAT_CIGAM&&!fat64)return Fail(e,@"支持 little-endian Mach-O 64 与 big-endian FAT/FAT64 容器");if(d.length<8)return Fail(e,@"FAT 头损坏");uint32_t count;memcpy(&count,(const char *)d.bytes+4,4);count=__builtin_bswap32(count);NSUInteger stride=fat64?32:20;if(!count||count>32||wanted>=count||!Range(d.length,8,(uint64_t)stride*count))return Fail(e,@"FAT 切片表损坏或切片编号无效");uint64_t off=0,size=0;const char *p=(const char *)d.bytes+8+wanted*stride;if(fat64){memcpy(&off,p+8,8);memcpy(&size,p+16,8);off=__builtin_bswap64(off);size=__builtin_bswap64(size);}else{uint32_t a,b;memcpy(&a,p+8,4);memcpy(&b,p+12,4);off=__builtin_bswap32(a);size=__builtin_bswap32(b);}if(off<8+stride*count||!Range(d.length,off,size)||size<32)return Fail(e,@"FAT 切片范围无效");NSData *s=[d subdataWithRange:NSMakeRange(off,size)];uint32_t m;memcpy(&m,s.bytes,4);if(m!=MH_MAGIC_64)return Fail(e,@"切片不是受支持的 Mach-O 64（静态归档不作为动态库解析）");return s;}

// 工具链里没有 llvm-mc 时（Workbench 运行时没有带），退回 otool -tvV。
// 两者都是子进程；进程内不再加载 libLLVM。
static NSString *TFOToolPath(void){
 NSString *tc=TFToolchainRoot();if(!tc)return nil;
 for(NSString *rel in @[@"theos-root/usr/bin/otool",@"ios-tools/usr/bin/otool",@"theos-root/usr/bin/otool-classic"]){
  NSString *p=[tc stringByAppendingPathComponent:rel];if([NSFileManager.defaultManager isExecutableFileAtPath:p])return p;
 }
 return nil;
}
static NSArray<NSString *> *TFOToolInstructions(NSData *slice,uint64_t startAddress,NSUInteger maxSteps,NSError **error){
 NSString *otool=TFOToolPath();if(!otool){if(error)*error=[NSError errorWithDomain:@"Dylix.Tools" code:4 userInfo:@{NSLocalizedDescriptionKey:@"工具链里没有 llvm-mc / otool，无法反汇编"}];return nil;}
 NSString *tmp=[NSTemporaryDirectory() stringByAppendingPathComponent:[NSString stringWithFormat:@"dylix-otool-%@.macho",NSUUID.UUID.UUIDString]];
 if(![slice writeToFile:tmp atomically:YES]){if(error)*error=[NSError errorWithDomain:@"Dylix.Tools" code:5 userInfo:@{NSLocalizedDescriptionKey:@"无法写入反汇编临时文件"}];return nil;}
 int fds[2];if(pipe(fds)!=0){[[NSFileManager defaultManager] removeItemAtPath:tmp error:nil];if(error)*error=[NSError errorWithDomain:@"Dylix.Tools" code:6 userInfo:@{NSLocalizedDescriptionKey:@"无法创建 otool 管道"}];return nil;}
 posix_spawn_file_actions_t actions;posix_spawn_file_actions_init(&actions);
 posix_spawn_file_actions_addopen(&actions,STDIN_FILENO,"/dev/null",O_RDONLY,0);
 posix_spawn_file_actions_adddup2(&actions,fds[1],STDOUT_FILENO);
 posix_spawn_file_actions_adddup2(&actions,fds[1],STDERR_FILENO);
 char *argv[]={(char *)otool.fileSystemRepresentation,"-tvV",(char *)tmp.fileSystemRepresentation,NULL};
 if(fds[1]>STDERR_FILENO)posix_spawn_file_actions_addclose(&actions,fds[1]);
 posix_spawnattr_t attr;posix_spawnattr_init(&attr);
 short aflags=0;
#ifdef POSIX_SPAWN_CLOEXEC_DEFAULT
 aflags|=POSIX_SPAWN_CLOEXEC_DEFAULT;
#endif
#ifdef POSIX_SPAWN_SETPGROUP
 if(posix_spawnattr_setpgroup(&attr,0)==0)aflags|=POSIX_SPAWN_SETPGROUP;
#endif
 posix_spawnattr_setflags(&attr,aflags);
 NSUInteger envCount=0;char **envp=TFEnvironmentForToolchain(TFToolchainRoot(),&envCount);
 pid_t pid=0;int spawnStatus=posix_spawn(&pid,otool.fileSystemRepresentation,&actions,&attr,argv,envp);
 TFFreeEnvironment(envp,envCount);
 posix_spawnattr_destroy(&attr);
 posix_spawn_file_actions_destroy(&actions);close(fds[1]);
 if(spawnStatus!=0){close(fds[0]);[[NSFileManager defaultManager] removeItemAtPath:tmp error:nil];if(error)*error=[NSError errorWithDomain:@"Dylix.Tools" code:spawnStatus userInfo:@{NSLocalizedDescriptionKey:[NSString stringWithFormat:@"无法启动 otool（%d）",spawnStatus]}];return nil;}
 NSMutableData *out=[TFReadTimed(fds[0],pid,90) mutableCopy];
 close(fds[0]);int st=0;while(waitpid(pid,&st,0)==-1&&errno==EINTR){}
 [[NSFileManager defaultManager] removeItemAtPath:tmp error:nil];
 NSString *text=[[NSString alloc] initWithData:out encoding:NSUTF8StringEncoding]?:@"";
 NSMutableArray<NSDictionary *> *rows=[NSMutableArray array];
 for(NSString *raw in [text componentsSeparatedByString:@"\n"]){
  NSString *line=[raw stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
  NSRange tab=[line rangeOfString:@"\t"];if(tab.location==NSNotFound)continue;
  NSString *addrText=[line substringToIndex:tab.location];
  unsigned long long addr=0;NSScanner *scan=[NSScanner scannerWithString:addrText];
  if(![scan scanHexLongLong:&addr]||!scan.isAtEnd)continue;
  NSString *ins=[[line substringFromIndex:tab.location+1] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
  if(!ins.length)continue;
  [rows addObject:@{@"address":@(addr),@"text":ins}];
 }
 [rows sortUsingComparator:^NSComparisonResult(NSDictionary *a,NSDictionary *b){return [a[@"address"] compare:b[@"address"]];}];
 NSMutableArray *result=[NSMutableArray array];
 for(NSDictionary *row in rows){if([row[@"address"] unsignedLongLongValue]<startAddress)continue;if(result.count>=maxSteps)break;[result addObject:row[@"text"]];}
 return result;
}
static NSArray<NSString *> *TFDisassembleInstructions(NSData *slice,NSData *code,uint64_t startAddress,NSUInteger maxSteps,NSError **error){
 NSString *tc=TFToolchainRoot();
 BOOL hasMC=NO;
 for(NSString *rel in @[@"theos-root/usr/lib/llvm-16/bin/llvm-mc",@"ollvm/bin/llvm-mc",@"theos-root/usr/bin/llvm-mc",@"swift-toolchain/usr/bin/llvm-mc"]){
  if(tc&&[NSFileManager.defaultManager isExecutableFileAtPath:[tc stringByAppendingPathComponent:rel]]){hasMC=YES;break;}
 }
 if(hasMC)return TFLLVMMCDisassemble(code,error);
 return TFOToolInstructions(slice,startAddress,maxSteps,error);
}

// ARM64 control-flow facts; never infer source code or indirect call targets.
static NSDictionary *Branch(uint32_t w,uint64_t pc){
 int64_t disp=0;NSString *kind=nil;BOOL conditional=NO,fall=YES;
 if((w&0x7c000000)==0x14000000){disp=((int64_t)(int32_t)(w<<6))>>4;kind=(w&0x80000000)?@"call":@"jump";fall=(w&0x80000000)!=0;}
 else if((w&0xff000010)==0x54000000){disp=((int64_t)(int32_t)(w<<8))>>11;kind=@"conditional";conditional=YES;}
 else if((w&0x7e000000)==0x34000000){disp=((int64_t)(int32_t)(w<<8))>>11;kind=@"compare_branch";conditional=YES;}
 else if((w&0x7e000000)==0x36000000){disp=((int64_t)(int32_t)(w<<13))>>16;kind=@"test_branch";conditional=YES;}
 else if((w&0xfffffc1f)==0xd65f0000||w==0xd65f0bff||w==0xd65f0fff){kind=@"return";fall=NO;}
 else if((w&0xfffffc1f)==0xd61f0000){kind=@"indirect_jump";fall=NO;}
 else if((w&0xfffffc1f)==0xd63f0000){kind=@"indirect_call";}
 if(!kind)return nil;NSMutableDictionary *r=[@{@"branchKind":kind,@"conditional":@(conditional),@"fallthrough":@(fall)} mutableCopy];if(disp||[@[@"call",@"jump",@"conditional",@"compare_branch",@"test_branch"] containsObject:kind])r[@"branchTarget"]=Hex(pc+disp);return r;
}

static BOOL Validate(NSDictionary *args,NSError **error){
 if(![args isKindOfClass:NSDictionary.class]){Fail(error,@"分析参数应为字典");return NO;}
 NSSet *keys=[NSSet setWithArray:@[@"binary_id",@"action",@"slice",@"offset",@"limit",@"query",@"address",@"file_offset",@"byte_count",@"encoding",@"key_hex"]];
 for(id key in args)if(![keys containsObject:key]){Fail(error,@"存在未知分析参数");return NO;}
 id action=args[@"action"];
 if(action&&(![action isKindOfClass:NSString.class]||![@[@"overview",@"obfuscation_scan",@"symbols",@"strings",@"disassemble",@"branches",@"headers",@"decode",@"functions",@"cfg",@"xrefs"] containsObject:action])){Fail(error,@"分析操作无效");return NO;}
 for(NSString *key in @[@"slice",@"offset",@"limit",@"file_offset",@"byte_count"]){id v=args[key];if(v&&(![v isKindOfClass:NSNumber.class]||CFGetTypeID((__bridge CFTypeRef)v)==CFBooleanGetTypeID()||!isfinite([v doubleValue])||[v doubleValue]<0||[v doubleValue]!=floor([v doubleValue])||[v doubleValue]>UINT32_MAX)){Fail(error,@"分页与切片参数必须为非负整数");return NO;}}
 if(args[@"limit"]&&([args[@"limit"] unsignedIntegerValue]<1||[args[@"limit"] unsignedIntegerValue]>200)){Fail(error,@"每页数量应为 1–200");return NO;}
 for(NSString *key in @[@"query",@"address",@"encoding",@"key_hex"]){id v=args[key];if(v&&(![v isKindOfClass:NSString.class]||[v length]>200)){Fail(error,@"查询或地址参数无效");return NO;}}
 if(args[@"binary_id"]&&!UUID(args[@"binary_id"])){Fail(error,@"二进制标识无效");return NO;}return YES;
}
NSDictionary *TFAIBinaryParse(NSData *data,NSDictionary *args,NSError **error){if(!Validate(args,error))return nil;if(!data.length||data.length>64*1024*1024)return Fail(error,@"二进制分析支持 64 MB 内文件");NSString *action=args[@"action"]?:@"overview";if(![@[@"overview",@"obfuscation_scan",@"symbols",@"strings",@"disassemble",@"branches",@"decode",@"functions",@"cfg",@"xrefs"] containsObject:action])return Fail(error,@"未知二进制分析操作");for(NSString *k in @[@"slice",@"offset",@"limit"]){id v=args[k];if(v&&(![v isKindOfClass:NSNumber.class]||[v doubleValue]<0||!isfinite([v doubleValue])||[v doubleValue]!=floor([v doubleValue])||[v doubleValue]>UINT32_MAX))return Fail(error,@"分页与切片参数必须为非负整数");}
 NSData *d=Slice(data,[args[@"slice"] unsignedIntegerValue],error);if(!d)return nil;struct mach_header_64 h;if(d.length<sizeof(h))return Fail(error,@"Mach-O 头损坏");memcpy(&h,d.bytes,sizeof(h));if(h.ncmds>10000||!Range(d.length,32,h.sizeofcmds))return Fail(error,@"加载命令范围无效");NSMutableArray *sections=[NSMutableArray new],*crypt=[NSMutableArray new],*deps=[NSMutableArray new];struct symtab_command syms={0};struct linkedit_data_command starts={0};uint64_t imageBase=0;NSString *uuid=@"",*install=@"";NSMutableArray *rpaths=[NSMutableArray new];NSUInteger p=32,end=32+h.sizeofcmds;uint64_t sectionBytes=0;
 for(uint32_t i=0;i<h.ncmds;i++){struct load_command c;if(!Range(end,p,8))return Fail(error,@"加载命令截断");memcpy(&c,(const char *)d.bytes+p,8);if(c.cmdsize<8||c.cmdsize%8||!Range(end,p,c.cmdsize))return Fail(error,@"加载命令长度无效");const char *b=(const char *)d.bytes+p;
 if(c.cmd==LC_SEGMENT_64){struct segment_command_64 s;if(c.cmdsize<sizeof(s))return Fail(error,@"段头截断");memcpy(&s,b,sizeof(s));if(!strncmp(s.segname,"__TEXT",16))imageBase=s.vmaddr;if(s.nsects>10000||sizeof(s)+(uint64_t)s.nsects*sizeof(struct section_64)>c.cmdsize)return Fail(error,@"节表越界");for(uint32_t j=0;j<s.nsects;j++){struct section_64 sec;memcpy(&sec,b+sizeof(s)+j*sizeof(sec),sizeof(sec));if(sec.addr>UINT64_MAX-sec.size)return Fail(error,@"节虚拟地址溢出");BOOL zero=(sec.flags&SECTION_TYPE)==S_ZEROFILL||(sec.flags&SECTION_TYPE)==S_GB_ZEROFILL||(sec.flags&SECTION_TYPE)==S_THREAD_LOCAL_ZEROFILL;if(!zero){sectionBytes+=sec.size;if(sectionBytes>d.length)return Fail(error,@"节数据重叠或总扫描范围超限");}if(!zero&&!Range(d.length,sec.offset,sec.size))return Fail(error,@"节数据越界");NSString *name=[[NSString alloc]initWithBytes:sec.sectname length:strnlen(sec.sectname,16) encoding:NSUTF8StringEncoding]?:@"?",*seg=[[NSString alloc]initWithBytes:sec.segname length:strnlen(sec.segname,16) encoding:NSUTF8StringEncoding]?:@"?";[sections addObject:@{@"name":name,@"segment":seg,@"address":@(sec.addr),@"offset":@(sec.offset),@"size":@(sec.size),@"flags":@(sec.flags),@"zeroFill":@(zero),@"executable":@(!zero&&(s.initprot&4)&&(sec.flags&(S_ATTR_PURE_INSTRUCTIONS|S_ATTR_SOME_INSTRUCTIONS)))}];}}
 if(c.cmd==LC_FUNCTION_STARTS){if(c.cmdsize<sizeof(starts))return Fail(error,@"函数起点命令截断");memcpy(&starts,b,sizeof(starts));}
 if(c.cmd==LC_SYMTAB){if(c.cmdsize<sizeof(syms))return Fail(error,@"符号表命令截断");memcpy(&syms,b,sizeof(syms));}
 if(c.cmd==LC_ENCRYPTION_INFO||c.cmd==LC_ENCRYPTION_INFO_64){struct encryption_info_command cinfo;if(c.cmdsize<(c.cmd==LC_ENCRYPTION_INFO_64?24:sizeof(cinfo)))return Fail(error,@"加密命令截断");memcpy(&cinfo,b,sizeof(cinfo));if(!Range(d.length,cinfo.cryptoff,cinfo.cryptsize))return Fail(error,@"加密范围越界");if(cinfo.cryptid)[crypt addObject:@{@"cryptid":@(cinfo.cryptid),@"offset":@(cinfo.cryptoff),@"size":@(cinfo.cryptsize)}];}
 if(c.cmd==LC_UUID&&c.cmdsize>=24){uuid=[[NSUUID alloc]initWithUUIDBytes:(const unsigned char *)b+8].UUIDString;}
 if(c.cmd==LC_LOAD_DYLIB||c.cmd==LC_LOAD_WEAK_DYLIB||c.cmd==LC_REEXPORT_DYLIB||c.cmd==LC_ID_DYLIB||c.cmd==LC_RPATH){uint32_t off=0;NSUInteger minimum=c.cmd==LC_RPATH?12:24;if(c.cmdsize<minimum)return Fail(error,@"路径命令截断");memcpy(&off,b+8,4);if(off<minimum||off>=c.cmdsize)return Fail(error,@"路径字符串越界");NSString *s=CStr(d,p+off,p+c.cmdsize);if(c.cmd==LC_ID_DYLIB)install=s;else if(c.cmd==LC_RPATH)[rpaths addObject:s];else[deps addObject:s];}p+=c.cmdsize;}
 if(p!=end)return Fail(error,@"加载命令数量和大小不一致");NSString *cpu=h.cputype==CPU_TYPE_ARM64?((h.cpusubtype&0xffffff)==2?@"arm64e":@"arm64"):[NSString stringWithFormat:@"cpu-%d",h.cputype];
 if([action isEqual:@"decode"]){
  NSString *encoding=args[@"encoding"];NSUInteger at=[args[@"file_offset"] unsignedIntegerValue],count=[args[@"byte_count"] unsignedIntegerValue];
  if(!args[@"file_offset"]||!count||count>8192||!Range(d.length,at,count))return Fail(error,@"解码需指定切片内 file_offset 和 1–8192 字节 byte_count");
  if(Intersects(at,count,crypt))return Fail(error,@"所选范围属于映像加密区域，不适用此编码解码工具");
  NSData *input=[d subdataWithRange:NSMakeRange(at,count)],*decoded=nil;
  if([encoding isEqual:@"base64"]){NSString *text=[[NSString alloc]initWithData:input encoding:NSASCIIStringEncoding];if(text){text=[[text componentsSeparatedByCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet] componentsJoinedByString:@""];decoded=[[NSData alloc]initWithBase64EncodedString:text options:0];}}
  else if([encoding isEqual:@"hex"]||[encoding isEqual:@"xor"]){NSString *hex=[encoding isEqual:@"hex"]?[[NSString alloc]initWithData:input encoding:NSASCIIStringEncoding]:args[@"key_hex"];NSData *bytes=DecodeHex(hex,[encoding isEqual:@"xor"],error);if(!bytes)return nil;if([encoding isEqual:@"hex"])decoded=bytes;else{NSMutableData *out=[input mutableCopy];for(NSUInteger i=0;i<out.length;i++)((uint8_t *)out.mutableBytes)[i]^=((const uint8_t *)bytes.bytes)[i%bytes.length];decoded=out;}}
  else return Fail(error,@"encoding 请选择 base64、hex 或 xor；XOR 需给出已知 key_hex");
  if(!decoded)return Fail(error,@"file_offset/byte_count 所选内容不符合 Base64；核对切片内文件偏移和精确长度，排除末尾 NUL。没有编码依据时继续其他分析，不要重复相同失败调用。");NSUInteger shown=MIN(decoded.length,4096);NSMutableString *hex=[NSMutableString new];for(NSUInteger i=0;i<shown;i++)[hex appendFormat:@"%02x",((const uint8_t *)decoded.bytes)[i]];NSString *text=[[NSString alloc]initWithBytes:decoded.bytes length:shown encoding:NSUTF8StringEncoding];return @{@"encoding":encoding,@"decodedBytes":@(decoded.length),@"hex":hex,@"text":text?:@"",@"truncated":@(shown<decoded.length),@"note":@"本机有界字节变换；XOR 仅使用给定密钥，不尝试恢复未知密钥。与 FairPlay 映像解密无关。"};
 }
 if([action isEqual:@"obfuscation_scan"])return ObfuscationScan(d,sections,crypt);
 if([action isEqual:@"overview"])return @{@"cpu":cpu,@"fileType":@(h.filetype),@"uuid":uuid,@"encrypted":@(crypt.count>0),@"encryptionRanges":crypt,@"sections":sections,@"dependencies":deps,@"installName":install,@"rpaths":rpaths,@"slice":args[@"slice"]?:@0,@"bytes":@(d.length),@"note":@"只读静态分析，未运行或解密。未发现映像加密不代表没有字符串加密或混淆。"};
 NSUInteger offset=[args[@"offset"] unsignedIntegerValue],limit=MIN(200,MAX(1,args[@"limit"]?[args[@"limit"] unsignedIntegerValue]:80));NSString *query=args[@"query"];if(query&&(![query isKindOfClass:NSString.class]||query.length>200))return Fail(error,@"查询字符串过长或类型不符");NSMutableArray *items=[NSMutableArray new];NSUInteger matches=0;BOOL more=NO;

 if([@[@"functions",@"cfg",@"xrefs"] containsObject:action]){
  if(h.cputype!=CPU_TYPE_ARM64)return Fail(error,@"控制流分析仅支持 ARM64 / arm64e");
  NSMutableDictionary<NSNumber *,NSString *> *names=[NSMutableDictionary new];NSMutableSet<NSNumber *> *entries=[NSMutableSet new];
  BOOL(^codeAddress)(uint64_t)=^BOOL(uint64_t a){for(NSDictionary *sec in sections)if([sec[@"executable"] boolValue]&&a>=[sec[@"address"] unsignedLongLongValue]&&a-[sec[@"address"] unsignedLongLongValue]<[sec[@"size"] unsignedLongLongValue])return YES;return NO;};
  if(syms.nsyms<=2000000&&Range(d.length,syms.symoff,(uint64_t)syms.nsyms*16)&&Range(d.length,syms.stroff,syms.strsize)&&!Intersects(syms.symoff,(uint64_t)syms.nsyms*16,crypt)&&!Intersects(syms.stroff,syms.strsize,crypt))for(uint32_t i=0;i<syms.nsyms;i++){struct nlist_64 n;memcpy(&n,(const char *)d.bytes+syms.symoff+i*16,16);if((n.n_type&N_STAB)||((n.n_type&N_TYPE)!=N_SECT)||!codeAddress(n.n_value)||n.n_un.n_strx>=syms.strsize)continue;NSString *name=CStr(d,syms.stroff+n.n_un.n_strx,syms.stroff+syms.strsize);if(name.length){names[@(n.n_value)]=name;[entries addObject:@(n.n_value)];}}
  if(starts.datasize){if(!Range(d.length,starts.dataoff,starts.datasize)||Intersects(starts.dataoff,starts.datasize,crypt))return Fail(error,@"函数起点数据越界或加密");uint64_t pc=imageBase;NSUInteger at=starts.dataoff,stop=at+starts.datasize;while(at<stop&&entries.count<200000){uint64_t delta=0;unsigned shift=0;BOOL done=NO;while(at<stop&&shift<64){uint8_t b=((const uint8_t *)d.bytes)[at++];if(shift==63&&(b&0x7e))return Fail(error,@"函数起点 ULEB 溢出");delta|=(uint64_t)(b&127)<<shift;if(!(b&128)){done=YES;break;}shift+=7;}if(!done)return Fail(error,@"函数起点 ULEB 截断");if(!delta)break;if(pc>UINT64_MAX-delta)return Fail(error,@"函数地址溢出");pc+=delta;if(codeAddress(pc)&&!(pc&3))[entries addObject:@(pc)];}}
  NSArray<NSNumber *> *ordered=[entries.allObjects sortedArrayUsingSelector:@selector(compare:)];
  if([action isEqual:@"functions"]){for(NSUInteger i=0;i<ordered.count;i++){uint64_t pc=ordered[i].unsignedLongLongValue;NSString *name=names[ordered[i]]?:[@"sub_" stringByAppendingFormat:@"%llx",(unsigned long long)pc];if(query.length&&[name rangeOfString:query options:NSCaseInsensitiveSearch].location==NSNotFound)continue;if(matches++<offset)continue;if(items.count>=limit){more=YES;break;}[items addObject:@{@"address":Hex(pc),@"name":name,@"source":names[ordered[i]]?@"symbol":@"LC_FUNCTION_STARTS",@"nextEntry":i+1<ordered.count?Hex(ordered[i+1].unsignedLongLongValue):(id)NSNull.null}];}return @{@"items":items,@"hasMore":@(more),@"next_offset":more?@(offset+items.count):(id)NSNull.null,@"totalEntries":@(ordered.count),@"note":@"入口来自符号及 LC_FUNCTION_STARTS；不保证覆盖内联、尾合并或混淆函数。nextEntry 不是已证明的函数末尾。"};}
  uint64_t address=0;NSScanner *scan=[args[@"address"] isKindOfClass:NSString.class]?[NSScanner scannerWithString:args[@"address"]]:nil;if(!scan||![scan scanHexLongLong:&address]||!scan.isAtEnd||(address&3))return Fail(error,@"请指定对齐的十六进制 address，先从 functions 或 disassemble 获取");
  NSDictionary *section=nil;for(NSDictionary *sec in sections)if([sec[@"executable"] boolValue]&&address>=[sec[@"address"] unsignedLongLongValue]&&address-[sec[@"address"] unsignedLongLongValue]<[sec[@"size"] unsignedLongLongValue]){section=sec;break;}if(!section)return Fail(error,@"地址不在指令节内");
  uint64_t begin=[section[@"address"] unsignedLongLongValue],end=begin+[section[@"size"] unsignedLongLongValue];BOOL cfg=[action isEqual:@"cfg"];uint64_t first=cfg?address:begin;
  if(cfg)for(NSNumber *entry in ordered)if(entry.unsignedLongLongValue>address){end=MIN(end,entry.unsignedLongLongValue);break;}
  if((uint64_t)offset*4>=end-first)return Fail(error,@"指令分页已超出扫描范围");first+=(uint64_t)offset*4;uint64_t last=MIN(end,first+4096*4);NSMutableSet *leaders=[NSMutableSet setWithObject:@(first)];NSMutableArray *edges=[NSMutableArray new],*unresolved=[NSMutableArray new];
  for(uint64_t pc=first;pc+4<=last;pc+=4){uint64_t at=[section[@"offset"] unsignedLongLongValue]+pc-begin;if(Intersects(at,4,crypt))return Fail(error,@"指令范围加密，需提供可读取副本");uint32_t word;memcpy(&word,(const char *)d.bytes+at,4);NSDictionary *branch=Branch(word,pc);if(!branch)continue;uint64_t dest=0;if(branch[@"branchTarget"])[[NSScanner scannerWithString:branch[@"branchTarget"]] scanHexLongLong:&dest];
   if(!cfg){if(dest==address&&branch[@"branchTarget"]){if(items.count>=limit){more=YES;last=pc;break;}NSMutableDictionary *r=[branch mutableCopy];r[@"address"]=Hex(pc);r[@"fileOffset"]=@(at);[items addObject:r];}continue;}
   NSString *kind=branch[@"branchKind"];BOOL call=[kind containsString:@"call"];if(branch[@"branchTarget"]){[edges addObject:@{@"from":Hex(pc),@"to":Hex(dest),@"kind":kind,@"internal":@(dest>=first&&dest<last)}];if(!call&&dest>=first&&dest<last)[leaders addObject:@(dest)];}else if([kind hasPrefix:@"indirect"])[unresolved addObject:@{@"address":Hex(pc),@"kind":kind}];
   if(!call&&pc+4<last){[leaders addObject:@(pc+4)];if([branch[@"fallthrough"] boolValue])[edges addObject:@{@"from":Hex(pc),@"to":Hex(pc+4),@"kind":@"fallthrough",@"internal":@YES}];}
  }
  if(!cfg)return @{@"items":items,@"hasMore":@(last<end),@"next_offset":last<end?@((last-begin)/4):(id)NSNull.null,@"scanStart":Hex(first),@"scanEnd":Hex(last),@"note":@"仅当前指令节的直接 B/BL/B.cond/CBZ/TBZ 引用；间接调用和数据引用未包括。"};
  NSArray *startsSorted=[leaders.allObjects sortedArrayUsingSelector:@selector(compare:)];NSMutableArray *blocks=[NSMutableArray new];for(NSUInteger i=0;i<startsSorted.count&&blocks.count<limit;i++){uint64_t a=[startsSorted[i] unsignedLongLongValue],b=i+1<startsSorted.count?[startsSorted[i+1] unsignedLongLongValue]:last;[blocks addObject:@{@"start":Hex(a),@"endExclusive":Hex(b),@"instructionCount":@((b-a)/4)}];}
  return @{@"blocks":blocks,@"edges":edges.count>limit*2?[edges subarrayWithRange:NSMakeRange(0,limit*2)]:edges,@"unresolved":unresolved.count>limit?[unresolved subarrayWithRange:NSMakeRange(0,limit)]:unresolved,@"address":Hex(address),@"scanEnd":Hex(last),@"truncated":@(last<end||startsSorted.count>limit||edges.count>limit*2||unresolved.count>limit),@"note":@"有界候选控制流图；未证明函数边界、可达性、异常边或间接跳转目标。"};
 }
 if([action isEqual:@"symbols"]){if(!Range(d.length,syms.symoff,(uint64_t)syms.nsyms*16)||!Range(d.length,syms.stroff,syms.strsize)||syms.nsyms>2000000)return Fail(error,@"符号表范围或数量无效");if(Intersects(syms.symoff,(uint64_t)syms.nsyms*16,crypt)||Intersects(syms.stroff,syms.strsize,crypt))return Fail(error,@"符号表位于加密范围，需提供可读取副本");for(uint32_t i=0;i<syms.nsyms;i++){struct nlist_64 n;memcpy(&n,(const char *)d.bytes+syms.symoff+i*16,16);if(n.n_un.n_strx>=syms.strsize)continue;NSString *s=CStr(d,syms.stroff+n.n_un.n_strx,syms.stroff+syms.strsize);if(!s.length||(query.length&&[s rangeOfString:query options:NSCaseInsensitiveSearch].location==NSNotFound))continue;if(matches++<offset)continue;if(items.count>=limit){more=YES;break;}[items addObject:@{@"name":s,@"address":Hex(n.n_value),@"type":((n.n_type&N_TYPE)==N_UNDF?@"undefined":@"defined"),@"external":@((n.n_type&N_EXT)!=0)}];}}
 else if([action isEqual:@"strings"]){for(NSDictionary *sec in sections){if([sec[@"zeroFill"] boolValue]||[sec[@"executable"] boolValue])continue;NSUInteger at=[sec[@"offset"] unsignedIntegerValue],finish=at+[sec[@"size"] unsignedIntegerValue],start=at;while(at<=finish){uint8_t ch=at<finish?((uint8_t *)d.bytes)[at]:0;BOOL printable=ch>=32&&ch<=126;if(printable){at++;continue;}NSUInteger len=at-start;if(len>=4&&!Intersects(start,len,crypt)){NSString *s=[[NSString alloc]initWithBytes:(const char *)d.bytes+start length:MIN(len,512) encoding:NSUTF8StringEncoding];if(!query.length||[s rangeOfString:query options:NSCaseInsensitiveSearch].location!=NSNotFound){if(matches++>=offset){if(items.count>=limit){more=YES;break;}[items addObject:@{@"text":s?:@"",@"fileOffset":@(start),@"address":Hex([sec[@"address"] unsignedLongLongValue]+start-[sec[@"offset"] unsignedLongLongValue]),@"section":sec[@"name"],@"truncated":@(len>512)}];}}}at++;start=at;}if(more)break;}}
 else {if(h.cputype!=CPU_TYPE_ARM64)return Fail(error,@"反汇编仅支持 ARM64 / arm64e");uint64_t address=0;id raw=args[@"address"];if(raw){if(![raw isKindOfClass:NSString.class]||![raw length]||[raw length]>18)return Fail(error,@"地址请使用十六进制字符串");NSScanner *scan=[NSScanner scannerWithString:raw];if(![scan scanHexLongLong:&address]||!scan.isAtEnd)return Fail(error,@"地址格式无效");}NSDictionary *sec=nil;for(NSDictionary *s in sections)if([s[@"executable"] boolValue]&&(!raw||(address>=[s[@"address"] unsignedLongLongValue]&&address-[s[@"address"] unsignedLongLongValue]<[s[@"size"] unsignedLongLongValue]))){sec=s;break;}if(!sec)return Fail(error,@"没有可反汇编的指令节或地址不在指令节内");if(!raw)address=[sec[@"address"] unsignedLongLongValue];uint64_t delta=address-[sec[@"address"] unsignedLongLongValue];if((delta%4)||offset>([sec[@"size"] unsignedLongLongValue]-delta)/4)return Fail(error,@"地址/分页超出指令边界");uint64_t at=[sec[@"offset"] unsignedLongLongValue]+delta+offset*4,finish=[sec[@"offset"] unsignedLongLongValue]+[sec[@"size"] unsignedLongLongValue];address+=offset*4;NSUInteger steps=0,maxSteps=[action isEqual:@"branches"]?MIN((uint64_t)4096,(finish-at)/4):limit;
 NSUInteger windowWords=(NSUInteger)MIN((uint64_t)maxSteps,(finish-at)/4);NSError *disasmError=nil;NSArray<NSString *> *instructions=windowWords?TFDisassembleInstructions(d,[d subdataWithRange:NSMakeRange(at,windowWords*4)],address,windowWords,&disasmError):@[];if(!instructions&&disasmError)return Fail(error,disasmError.localizedDescription);
 while(at+4<=finish&&steps<maxSteps){if(Intersects(at,4,crypt))return Fail(error,@"所选指令范围已加密，请提供已解密副本");uint32_t word;memcpy(&word,(const char *)d.bytes+at,4);NSString *text=steps<instructions.count?instructions[steps]:[NSString stringWithFormat:@".word 0x%08x",word];NSMutableDictionary *row=[@{@"address":Hex(address),@"fileOffset":@(at),@"instruction":text} mutableCopy];NSDictionary *branch=Branch(word,address);if(branch)[row addEntriesFromDictionary:branch];if([action isEqual:@"disassemble"]||row[@"branchKind"]){[items addObject:row];if(items.count>=limit){at+=4;steps++;break;}}at+=4;address+=4;steps++;}more=at+4<=finish;return @{@"items":items,@"next_offset":more?@(offset+steps):(id)NSNull.null,@"hasMore":@(more),@"engine":@"llvm-mc / otool（子进程）",@"note":@"branches 报告 ARM64 直接/条件分支、返回与间接跳转类别；不解析间接目标。functions/cfg/xrefs 提供入口与候选控制流证据。"};}
 return @{@"items":items,@"next_offset":more?@(offset+items.count):(id)NSNull.null,@"hasMore":@(more),@"note":@"有界只读结果；已裁剪符号可能缺失；字符串扫描限可打印 ASCII。"};
}
NSDictionary *TFAIBinaryStage(NSData *data,NSString *name,NSError **error){if(!TFAIBinaryParse(data,@{@"action":@"overview"},error))return nil;NSString *identifier=NSUUID.UUID.UUIDString,*dir=[Root() stringByAppendingPathComponent:identifier];NSFileManager *fm=NSFileManager.defaultManager;if(![fm createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:@{NSFilePosixPermissions:@0700} error:error])return nil;NSDictionary *meta=@{@"sha256":Digest(data),@"name":name.lastPathComponent};if(![data writeToFile:[dir stringByAppendingPathComponent:@"input.dylib"] options:NSDataWritingAtomic error:error]||![[NSJSONSerialization dataWithJSONObject:meta options:0 error:nil] writeToFile:[dir stringByAppendingPathComponent:@"metadata.json"] options:NSDataWritingAtomic error:error]){[fm removeItemAtPath:dir error:nil];return nil;}return @{@"binaryInputID":identifier,@"name":name.lastPathComponent};}
NSDictionary *TFAIBinaryExecute(NSString *identifier,NSDictionary *args,NSError **error){if(!Validate(args,error))return nil;if(args[@"binary_id"]&&![args[@"binary_id"] isEqual:identifier])return Fail(error,@"二进制标识不一致");if(!UUID(identifier))return Fail(error,@"二进制附件标识无效");NSString *dir=[Root() stringByAppendingPathComponent:identifier],*path=[dir stringByAppendingPathComponent:@"input.dylib"];for(NSString *p in @[Root(),dir,path])if([[[NSFileManager.defaultManager attributesOfItemAtPath:p error:nil] objectForKey:NSFileType] isEqual:NSFileTypeSymbolicLink])return Fail(error,@"二进制目录不接受链接");NSDictionary *meta=[NSJSONSerialization JSONObjectWithData:[NSData dataWithContentsOfFile:[dir stringByAppendingPathComponent:@"metadata.json"]]?:NSData.data options:0 error:nil];if(![meta isKindOfClass:NSDictionary.class]||![meta[@"sha256"] isKindOfClass:NSString.class])return Fail(error,@"二进制元数据损坏，请重新添加附件");NSDictionary *a=[NSFileManager.defaultManager attributesOfItemAtPath:path error:error];if(![a[NSFileType] isEqual:NSFileTypeRegular]||[a[NSFileSize] unsignedLongLongValue]>64*1024*1024)return Fail(error,@"本机二进制副本丢失或超出大小限制");NSData *d=[NSData dataWithContentsOfFile:path options:0 error:error];if(!d||![Digest(d) isEqual:meta[@"sha256"]])return Fail(error,@"二进制副本已变化，请重新添加附件");if([args[@"action"] isEqual:@"headers"]){@synchronized(NSClassFromString(@"NSFileManager")){NSString *docs=NSSearchPathForDirectoriesInDomains(NSDocumentDirectory,NSUserDomainMask,YES).firstObject,*out=[docs stringByAppendingPathComponent:[@"ClassDump-" stringByAppendingString:identifier]];NSURL *cached=TFAIClassDumpExportURL(identifier);if(cached){NSData *info=[NSData dataWithContentsOfFile:[out stringByAppendingPathComponent:@"index.json"]];NSDictionary *index=info?[NSJSONSerialization JSONObjectWithData:info options:0 error:nil]:nil;if([index isKindOfClass:NSDictionary.class])return @{@"jobID":identifier,@"headers":index[@"headers"]?:@0,@"binaries":index[@"binaries"]?:@[],@"zipAvailable":@YES,@"note":@"复用同一哈希输入的已有导出；请检查每个镜像的状态与限制。"};}[NSFileManager.defaultManager removeItemAtPath:out error:nil];NSDictionary *index=TFAIClassDumpFile(path,out,nil,nil,error);if(!index)return nil;NSString *exports=[docs stringByAppendingPathComponent:@"ClassDumpExports"];if(![NSFileManager.defaultManager createDirectoryAtPath:exports withIntermediateDirectories:YES attributes:nil error:error]||!TFAIClassDumpZip(out,[exports stringByAppendingPathComponent:[identifier stringByAppendingPathExtension:@"zip"]],error))return nil;TMCDocumentPublishHeaders(docs,identifier,meta[@"name"]?:@"应用",[exports stringByAppendingPathComponent:[identifier stringByAppendingPathExtension:@"zip"]],nil);return @{@"jobID":identifier,@"headers":index[@"headers"]?:@0,@"binaries":index[@"binaries"]?:@[],@"limitations":index[@"limitations"]?:@"",@"zipAvailable":@YES,@"note":@"请检查每个镜像的导出状态。恢复声明，不是原始源码。可用 classdump_headers 按 job_id 读取。"};}}return TFAIBinaryParse(d,args,error);}
NSArray *TFAIBinarySchemas(void){return @[@{@"name":@"binary_inspect",@"description":@"Analyze ONLY selected local dylib binary_id. Read-only LLVM MC ARM64 disassembly, Mach-O overview/encryption ranges, symbols, ASCII strings, windowed ARM64 branch facts including conditional/compare/test branches and unresolved indirect transfers. functions lists symbol/LC_FUNCTION_STARTS entries; cfg returns bounded candidate blocks/edges; xrefs scans direct code references to address with instruction pagination (4096 instructions per call). headers exports ObjC declarations locally and returns jobID. decode performs bounded base64/hex decoding or XOR with a supplied key at slice-relative file_offset/byte_count, returning hex/text; not image decryption or key recovery. Hex decodes ASCII hex TEXT stored in file, not arbitrary raw machine bytes. byte_count must exclude trailing NUL; file_offset is a slice-relative FILE offset, not a virtual address. key_hex is a known XOR key of 1-64 bytes; hex text/key accept whitespace-separated even-length tokens with optional 0x prefixes. On validation errors correct the identified input only with evidence; do not repeat identical calls or invent a key/encoding. No arbitrary paths, execution, image decryption or complete decompilation. offset is item offset except disassemble/branches where it is instruction offset from address. Use next_offset with same action/address/slice/query. Encrypted instruction ranges are rejected.",@"parameters":@{@"type":@"object",@"properties":@{@"binary_id":@{@"type":@"string"},@"action":@{@"type":@"string",@"enum":@[@"overview",@"symbols",@"strings",@"disassemble",@"branches",@"headers",@"decode",@"functions",@"cfg",@"xrefs"]},@"slice":@{@"type":@"integer",@"minimum":@0},@"address":@{@"type":@"string"},@"offset":@{@"type":@"integer",@"minimum":@0},@"limit":@{@"type":@"integer",@"minimum":@1,@"maximum":@200},@"query":@{@"type":@"string"},@"file_offset":@{@"type":@"integer",@"minimum":@0},@"byte_count":@{@"type":@"integer",@"minimum":@1,@"maximum":@8192},@"encoding":@{@"type":@"string",@"enum":@[@"base64",@"hex",@"xor"]},@"key_hex":@{@"type":@"string"}},@"required":@[@"binary_id",@"action"],@"additionalProperties":@NO}}];}

NSSet *TFAIBinarySelectedIDs(NSDictionary *references){NSMutableSet *ids=[NSMutableSet new];if(![references isKindOfClass:NSDictionary.class])return ids;for(id ref in references.allValues){if(![ref isKindOfClass:NSDictionary.class])continue;id value=ref[@"binaryInputID"];if(UUID(value))[ids addObject:value];}return ids;}

NSURL *TFAIBinaryInputURL(NSString *identifier,NSError **error){if(!TFAIBinaryExecute(identifier,@{@"action":@"overview"},error))return nil;return [NSURL fileURLWithPath:[[Root() stringByAppendingPathComponent:identifier] stringByAppendingPathComponent:@"input.dylib"]];}

NSURL *TFAIBinarySliceURL(NSString *identifier,NSUInteger slice,NSError **error){
 NSDictionary *overview=TFAIBinaryExecute(identifier,@{@"action":@"overview",@"slice":@(slice)},error);if(!overview)return nil;
 if(![@[@"arm64",@"arm64e"] containsObject:overview[@"cpu"]])return Fail(error,@"逆向引擎入口仅支持 ARM64 / arm64e 切片");
 if([overview[@"encrypted"] boolValue])return Fail(error,@"所选切片含加密范围，不能交给反编译引擎");
 NSString *dir=[Root() stringByAppendingPathComponent:identifier];NSData *data=[NSData dataWithContentsOfFile:[dir stringByAppendingPathComponent:@"input.dylib"] options:0 error:error];NSDictionary *meta=[NSJSONSerialization JSONObjectWithData:[NSData dataWithContentsOfFile:[dir stringByAppendingPathComponent:@"metadata.json"]]?:NSData.data options:0 error:nil];
 if(!data||![Digest(data) isEqual:meta[@"sha256"]])return Fail(error,@"读取期间二进制副本已变化，请重新附加");
 NSData *thin=Slice(data,slice,error);if(!thin)return nil;NSString *path=[dir stringByAppendingPathComponent:[NSString stringWithFormat:@"analysis-slice-%lu.macho",(unsigned long)slice]];
 if([[[NSFileManager.defaultManager attributesOfItemAtPath:path error:nil] objectForKey:NSFileType] isEqual:NSFileTypeSymbolicLink])return Fail(error,@"切片缓存不接受链接");
 if(![thin writeToFile:path options:NSDataWritingAtomic error:error])return nil;return [NSURL fileURLWithPath:path];
}

NSArray *TFAIObfuscationSchemas(void){return @[@{@"name":@"binary_obfuscation_scan",@"description":@"Read-only evidence scan for a selected staged ARM64/arm64e Mach-O. Detects LC_ENCRYPTION_INFO, high-entropy data, indirect dispatcher-like control flow and abnormal conditional-branch density. Heuristic findings require CFG/disassembly or sandbox_reverse confirmation; it never executes code or recovers unknown keys.",@"parameters":@{@"type":@"object",@"properties":@{@"binary_id":@{@"type":@"string"},@"slice":@{@"type":@"integer",@"minimum":@0}},@"required":@[@"binary_id"],@"additionalProperties":@NO}}];}

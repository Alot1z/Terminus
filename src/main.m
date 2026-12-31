#import "krw.h"

#import <UIKit/UIKit.h>
#import <string.h>
#import <sys/sysctl.h>

// Returns nil when the sysctl cannot be read reliably or the value is not a
// short printable identifier. Callers must label nil as "unavailable".
static NSString *SystemValue(const char *name)
{
    size_t size = 0;
    if (sysctlbyname(name, NULL, &size, NULL, 0) != 0 || size < 2 || size > 256) {
        return nil;
    }

    NSMutableData *data = [NSMutableData dataWithLength:size];
    if (sysctlbyname(name, data.mutableBytes, &size, NULL, 0) != 0 || size < 2) {
        return nil;
    }
    const char *bytes = data.bytes;
    if (bytes[size - 1] != '\0') {
        return nil;
    }
    size_t length = strnlen(bytes, size);
    if (length == 0 || length != size - 1) {
        return nil;
    }
    for (size_t i = 0; i < length; ++i) {
        unsigned char c = (unsigned char)bytes[i];
        BOOL allowed = (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') ||
            (c >= 'a' && c <= 'z') || c == ',' || c == '.' || c == '_' ||
            c == '-' || c == ' ';
        if (!allowed) {
            return nil;
        }
    }
    return [NSString stringWithUTF8String:bytes];
}

// Display-only copy of the exact device/build pairs in
// sources/krw/target_profile.m at upstream commit
// b5756377e387df3cd8c91cf848fa032ff838de3f. The kernel code uses its own
// table; this copy only drives the diagnostic screen.
static NSString *const kSupportedTargets[] = {
    @"iPad16,1/24B156",
    @"iPhone12,1/24B156",
    @"iPhone12,3/24B156",
    @"iPhone12,8/24B156",
    @"iPhone12,8/24A446",
    @"iPhone19,2/24A446",
    @"iPhone19,4/24A94425",
    @"iPhone19,4/24C65",
    @"iPhone16,1/24A446",
};

static BOOL TargetMatchesProfileTable(NSString *model, NSString *build)
{
    if (!model.length || !build.length) return NO;
    NSString *pair = [NSString stringWithFormat:@"%@/%@", model, build];
    for (size_t i = 0; i < sizeof(kSupportedTargets) / sizeof(kSupportedTargets[0]); ++i) {
        if ([pair isEqualToString:kSupportedTargets[i]]) return YES;
    }
    return NO;
}

static NSString *TargetTableSummary(NSString *model, NSString *build)
{
    if (!model.length) return @"unavailable (device model could not be read)";
    if (!build.length) return @"unavailable (OS build could not be read)";
    if (TargetMatchesProfileTable(model, build)) {
        return [NSString stringWithFormat:@"%@/%@ is in the exact target table", model, build];
    }
    return [NSString stringWithFormat:
        @"%@/%@ is NOT in the exact target table (%zu supported pairs)", model, build,
        sizeof(kSupportedTargets) / sizeof(kSupportedTargets[0])];
}

@interface TerminusViewController : UIViewController
@property(nonatomic) UITextView *output;
@property(nonatomic) UILabel *statusLabel;
@property(nonatomic) UIButton *runButton;
@property(nonatomic) NSMutableArray<NSString *> *pendingLogs;
@property(nonatomic) BOOL logFlushPending;
@property(nonatomic) BOOL running;
@property(nonatomic) BOOL autoStarted;
@property(nonatomic, copy) NSString *initializationState;
@end

@implementation TerminusViewController

- (instancetype)init
{
    self = [super initWithNibName:nil bundle:nil];
    if (self) {
        _initializationState = @"not run";
    }
    return self;
}

- (NSString *)headerText
{
    NSString *model = SystemValue("hw.machine");
    NSString *build = SystemValue("kern.osversion");
    NSString *iosVersion = UIDevice.currentDevice.systemVersion;
    if (!iosVersion.length) iosVersion = @"unavailable";

    return [NSString stringWithFormat:
        @"Terminus\n"
         "Modified unsigned build — GPL-3.0, no warranty.\n"
         "Source: github.com/Alot1z/Terminus (fork of Revealer-team/Terminus)\n\n"
         "Device model: %@\n"
         "iOS version: %@\n"
         "OS build: %@\n"
         "Target table: %@\n"
         "Initialization: %@\n\n"
         "Tap RUN TESTS to initialize and verify kernel I/O.\n",
        model.length ? model : @"unavailable",
        iosVersion,
        build.length ? build : @"unavailable",
        TargetTableSummary(model, build),
        self.initializationState ?: @"not run"];
}

- (void)setInitializationState:(NSString *)state
{
    _initializationState = [state copy];
    dispatch_async(dispatch_get_main_queue(), ^{
        self.statusLabel.text = [NSString stringWithFormat:@"Initialization: %@",
                                 self.initializationState];
    });
}

- (void)viewDidLoad
{
    [super viewDidLoad];
    self.view.backgroundColor = UIColor.blackColor;

    self.output = [UITextView new];
    self.output.translatesAutoresizingMaskIntoConstraints = NO;
    self.output.backgroundColor = UIColor.blackColor;
    self.output.textColor = UIColor.whiteColor;
    self.output.font = [UIFont monospacedSystemFontOfSize:12
                                                   weight:UIFontWeightRegular];
    self.output.editable = NO;
    self.output.alwaysBounceVertical = YES;
    self.output.text = self.headerText;
    self.pendingLogs = [NSMutableArray array];

    self.statusLabel = [UILabel new];
    self.statusLabel.translatesAutoresizingMaskIntoConstraints = NO;
    self.statusLabel.textColor = UIColor.whiteColor;
    self.statusLabel.font = [UIFont monospacedSystemFontOfSize:12
                                                        weight:UIFontWeightSemibold];
    self.statusLabel.numberOfLines = 0;
    self.statusLabel.text = [NSString stringWithFormat:@"Initialization: %@",
                             self.initializationState ?: @"not run"];

    self.runButton = [UIButton buttonWithType:UIButtonTypeSystem];
    self.runButton.translatesAutoresizingMaskIntoConstraints = NO;
    self.runButton.backgroundColor = UIColor.whiteColor;
    self.runButton.tintColor = UIColor.blackColor;
    self.runButton.titleLabel.font = [UIFont monospacedSystemFontOfSize:14
                                                               weight:UIFontWeightSemibold];
    [self.runButton setTitle:@"RUN TESTS" forState:UIControlStateNormal];
    [self.runButton addTarget:self action:@selector(run)
             forControlEvents:UIControlEventTouchUpInside];

    [self.view addSubview:self.output];
    [self.view addSubview:self.statusLabel];
    [self.view addSubview:self.runButton];
    UILayoutGuide *safe = self.view.safeAreaLayoutGuide;
    [NSLayoutConstraint activateConstraints:@[
        [self.output.topAnchor constraintEqualToAnchor:safe.topAnchor],
        [self.output.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor
                                                  constant:12],
        [self.output.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor
                                                   constant:-12],
        [self.output.bottomAnchor constraintEqualToAnchor:self.statusLabel.topAnchor
                                                 constant:-8],
        [self.statusLabel.leadingAnchor constraintEqualToAnchor:self.output.leadingAnchor],
        [self.statusLabel.trailingAnchor constraintEqualToAnchor:self.output.trailingAnchor],
        [self.statusLabel.bottomAnchor constraintEqualToAnchor:self.runButton.topAnchor
                                                      constant:-8],
        [self.runButton.leadingAnchor constraintEqualToAnchor:self.output.leadingAnchor],
        [self.runButton.trailingAnchor constraintEqualToAnchor:self.output.trailingAnchor],
        [self.runButton.bottomAnchor constraintEqualToAnchor:safe.bottomAnchor
                                                    constant:-10],
        [self.runButton.heightAnchor constraintEqualToConstant:44],
    ]];
}

- (void)viewDidAppear:(BOOL)animated
{
    [super viewDidAppear:animated];
    if (self.autoStarted ||
        ![NSProcessInfo.processInfo.arguments containsObject:@"--auto"]) {
        return;
    }
    self.autoStarted = YES;
    [self run];
}

- (void)appendNow:(NSString *)line
{
    self.output.text = [self.output.text stringByAppendingFormat:@"%@\n", line];
    [self.output scrollRangeToVisible:NSMakeRange(self.output.text.length, 0)];
}

- (void)flushLogs
{
    if (!self.pendingLogs.count) return;
    [self appendNow:[self.pendingLogs componentsJoinedByString:@"\n"]];
    [self.pendingLogs removeAllObjects];
}

- (void)append:(NSString *)line
{
    if (!line.length) return;
    dispatch_async(dispatch_get_main_queue(), ^{
        [self flushLogs];
        [self appendNow:line];
    });
}

- (void)appendLog:(NSString *)line
{
    if (!line.length) return;
    dispatch_async(dispatch_get_main_queue(), ^{
        [self.pendingLogs addObject:line];
        if (self.logFlushPending) return;
        self.logFlushPending = YES;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 250 * NSEC_PER_MSEC),
                       dispatch_get_main_queue(), ^{
            self.logFlushPending = NO;
            [self flushLogs];
        });
    });
}

- (void)appendStage:(NSString *)title
{
    [self append:[NSString stringWithFormat:@"\n== %@ ==", title]];
}

- (void)setRunTitle:(NSString *)title
{
    dispatch_async(dispatch_get_main_queue(), ^{
        [self.runButton setTitle:title forState:UIControlStateNormal];
    });
}

- (void)finish:(int)status
{
    dispatch_async(dispatch_get_main_queue(), ^{
        self.running = NO;
        self.runButton.enabled = status != KRWStatusOK;
        [self.runButton setTitle:status == KRWStatusOK ? @"PASS" : @"TRY AGAIN"
                         forState:UIControlStateNormal];
    });
}

- (void)run
{
    if (self.running) return;
    self.running = YES;
    self.runButton.enabled = NO;
    self.initializationState = @"running (krw_init)";
    self.output.text = self.headerText;
    [self.runButton setTitle:@"INITIALIZING" forState:UIControlStateNormal];
    [self appendStage:@"1/2  Initialize"];
    [self append:@"Resolving KASLR and preparing the kernel primitive."];

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSArray<NSString *> *arguments = NSProcessInfo.processInfo.arguments;
        BOOL kaslrOnly = [arguments containsObject:@"--kaslr-only"];
        BOOL standardProofDuringInit =
            [arguments containsObject:@"--krw-proof"];
        BOOL bulkProofDuringInit =
            [arguments containsObject:@"--fast-bulk-rw-proof"];
        BOOL proofDuringInit = standardProofDuringInit || bulkProofDuringInit;
        krw_log_block_t logger = ^(NSString *line) {
            [self appendLog:line];
        };
        int status = krw_init(logger);

        if (status == KRWStatusSlideStaged) {
            if (kaslrOnly) {
                [self setInitializationState:@"KASLR slide staged and cached"];
                [self appendStage:@"PASS"];
                [self append:@"KASLR slide resolved and cached for this boot."];
                [self finish:KRWStatusOK];
                return;
            }
            [self append:@"KASLR slide cached. Continuing initialization."];
            [self setInitializationState:@"running second krw_init after KASLR slide"];
            status = krw_init(logger);
        }
        if (status != KRWStatusOK) {
            NSString *initError = [krw_last_error() copy] ?: @"Initialization failed.";
            [self setInitializationState:[NSString stringWithFormat:
                @"failed (status %d): %@", status, initError]];
            [self appendStage:@"FAIL"];
            [self append:initError];
            [self finish:status];
            return;
        }
        [self setInitializationState:@"ready (krw_init returned OK)"];

        NSString *machine = [SystemValue("hw.machine") lowercaseString] ?: @"";
        NSString *build = SystemValue("kern.osversion") ?: @"";
        // A zero read guard is reported only after this session has opened
        // its socket carrier and stopped ANE. Select its cleanup path from
        // that live state rather than from a fixed device name.
        KRWInfo sessionInfo = krw_info();
        BOOL stableSocket = sessionInfo.primitiveReadSize == sizeof(uint64_t) &&
            sessionInfo.sourceGuardSize == 0;
        NSString *suite = @"kernel I/O conformance";
        if (stableSocket) {
            suite = @"stable socket regression";
        } else if (bulkProofDuringInit) {
            suite = @"bulk regression";
        } else if ([machine isEqualToString:@"iphone19,4"] &&
                   [build isEqualToString:@"24A94425"]) {
            suite = @"libkrw conformance";
        }
        if (stableSocket || !proofDuringInit) {
            [self setRunTitle:@"TESTING"];
            [self appendStage:[NSString stringWithFormat:@"2/2  %@", suite]];
            [self append:stableSocket ?
                @"Checking a kernel read, write, restore, and 128 socket reads." :
                @"Verifying read, write, allocation and exact restore."];
            status = krw_run_probe();
            if (status != KRWStatusOK) {
                NSString *proofError = [krw_last_error() copy];
                if (stableSocket) {
                    int closeStatus = krw_deinit();
                    if (closeStatus != KRWStatusOK) {
                        [self append:[NSString stringWithFormat:
                            @"Cleanup failed: %@", krw_last_error()]];
                    }
                }
                [self setInitializationState:[NSString stringWithFormat:
                    @"initialized, but %@ failed (status %d)", suite, status]];
                [self appendStage:@"FAIL"];
                [self append:proofError ?: @"Conformance failed."];
                [self finish:status];
                return;
            }
        }

        KRWInfo info = krw_info();
        if (stableSocket) {
            status = krw_deinit();
            if (status != KRWStatusOK) {
                [self setInitializationState:[NSString stringWithFormat:
                    @"initialized, but socket cleanup failed (status %d)", status]];
                [self appendStage:@"FAIL"];
                [self append:[NSString stringWithFormat:
                    @"Socket cleanup failed: %@", krw_last_error()]];
                [self finish:status];
                return;
            }
        }
        [self setInitializationState:[NSString stringWithFormat:
            @"ready; %@ passed", suite]];
        [self appendStage:@"PASS"];
        [self append:[NSString stringWithFormat:@"%@ passed.", suite]];
        [self append:[NSString stringWithFormat:
            @"Kernel base: %#llx\nKernel slide: %#llx\nCapabilities: %#llx",
            info.kernelBase, info.kernelSlide, info.capabilities]];
        [self finish:KRWStatusOK];
    });
}

@end


@interface TerminusSceneDelegate : UIResponder <UIWindowSceneDelegate>
@property(nonatomic) UIWindow *window;
@end

@implementation TerminusSceneDelegate

- (void)scene:(UIScene *)scene
    willConnectToSession:(UISceneSession *)session
                 options:(UISceneConnectionOptions *)options
{
    (void)session;
    (void)options;
    if (![scene isKindOfClass:UIWindowScene.class]) return;

    self.window = [[UIWindow alloc] initWithWindowScene:(UIWindowScene *)scene];
    self.window.rootViewController = [TerminusViewController new];
    [self.window makeKeyAndVisible];
}

@end


@interface TerminusAppDelegate : UIResponder <UIApplicationDelegate>
@end

@implementation TerminusAppDelegate

- (BOOL)application:(UIApplication *)application
    didFinishLaunchingWithOptions:(NSDictionary *)options
{
    (void)options;
    application.idleTimerDisabled = YES;
    return YES;
}

@end


int main(int argc, char *argv[])
{
    @autoreleasepool {
        return UIApplicationMain(argc, argv, nil,
            NSStringFromClass(TerminusAppDelegate.class));
    }
}

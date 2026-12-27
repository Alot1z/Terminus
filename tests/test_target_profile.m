// Host-side negative test for the real target-profile lookup and guard order.
//
// Compile on macOS:
//   clang -fobjc-arc -framework Foundation -I sources/krw \
//     tests/test_target_profile.m -o build/test-target-profile
//
// Run from the repository root. This test runs KRWTargetProfileFind, the
// lookup the app calls in sources/krw/krw.m. It checks that all 8 supported
// pairs resolve, that iPhone16,1 never appears, that unknown or malformed
// identifiers return the documented unsupported result (NULL profile and
// name "unsupported"), and that the source guard returns before template
// loading and transport start. It does not prove runtime behaviour on a
// device.

#import <Foundation/Foundation.h>
#import <stdio.h>
#import <string.h>
#import <strings.h>

#include "../sources/krw/target_profile.m"

static int gFailures = 0;

static void check(BOOL condition, NSString *message) {
    if (!condition) {
        fprintf(stderr, "FAIL: %s\n", message.UTF8String);
        gFailures += 1;
    }
}

static NSUInteger FindAfter(NSString *text, NSString *needle, NSUInteger from) {
    if (from == NSNotFound || from >= text.length) return NSNotFound;
    NSRange range = [text rangeOfString:needle options:0
                                  range:NSMakeRange(from, text.length - from)];
    return range.location;
}

static BOOL GuardOrderOK(void) {
    NSError *error = nil;
    NSString *krw = [NSString stringWithContentsOfFile:@"sources/krw/krw.m"
                                              encoding:NSUTF8StringEncoding
                                                 error:&error];
    NSString *api = [NSString stringWithContentsOfFile:@"sources/krw/krw_api.m"
                                              encoding:NSUTF8StringEncoding
                                                 error:&error];
    if (!krw || !api) {
        check(NO, @"cannot read sources/krw/krw.m or krw_api.m for guard order");
        return NO;
    }
    NSUInteger init = FindAfter(krw, @"- (BOOL)initializeWithError:", 0);
    NSUInteger machine = FindAfter(krw, @"SysctlString(\"hw.machine\")", init);
    NSUInteger build = FindAfter(krw, @"SysctlString(\"kern.osversion\")", machine);
    NSUInteger lookup = FindAfter(krw, @"_profile = KRWTargetProfileFind(machine, build);", build);
    NSUInteger unsupported = FindAfter(krw, @"unsupported exact target", lookup);
    NSUInteger templates = FindAfter(krw, @"[self loadTemplates:error]", unsupported);
    NSUInteger transport = FindAfter(krw, @"[_transport startWithError:&transportError]", templates);
    NSUInteger apiInit = FindAfter(api, @"[gContext initializeWithError:&error]", 0);
    NSUInteger socketCarrier = FindAfter(api, @"openStableSocketCarrierWithError", apiInit);
    BOOL ordered = init != NSNotFound && machine != NSNotFound &&
        build != NSNotFound && lookup != NSNotFound &&
        unsupported != NSNotFound && templates != NSNotFound &&
        transport != NSNotFound && apiInit != NSNotFound &&
        socketCarrier != NSNotFound &&
        init < machine && machine < build && build < lookup &&
        lookup < unsupported && unsupported < templates &&
        templates < transport && apiInit < socketCarrier;
    check(ordered, @"guard order is not lookup -> fail -> templates -> transport");
    printf("GUARD_ORDER lookup_before_unsupported=%d unsupported_before_loadTemplates=%d "
           "loadTemplates_before_transport_start=%d initialize_before_socket_carrier=%d\n",
           lookup < unsupported, unsupported < templates,
           templates < transport, apiInit < socketCarrier);
    return ordered;
}

static void ExpectUnsupported(NSString *machine, NSString *build,
                              NSString *category, NSString *label,
                              BOOL guardOrder) {
    const KRWTargetProfile *profile = KRWTargetProfileFind(machine, build);
    NSString *name = KRWTargetProfileName(profile);
    BOOL ok = profile == NULL && [name isEqualToString:@"unsupported"];
    check(ok, [NSString stringWithFormat:@"%@ %@ did not return unsupported",
                                         category, label]);
    printf("FAILURE_CASE %s %s -> profile=%s name=%s kernel_access=%s\n",
           category.UTF8String, label.UTF8String,
           profile ? "NONNULL" : "NULL", name.UTF8String,
           (ok && guardOrder) ? "blocked_before_transport_start" : "ORDER_CHECK_FAILED");
}

int main(void) {
    @autoreleasepool {
        const size_t count = sizeof(kProfiles) / sizeof(kProfiles[0]);
        check(count == 8, [NSString stringWithFormat:@"table has %zu entries, expected 8", count]);

        NSArray<NSString *> *expected = @[
            @"iPad16,1/24B156",
            @"iPhone12,1/24B156",
            @"iPhone12,3/24B156",
            @"iPhone12,8/24B156",
            @"iPhone12,8/24A446",
            @"iPhone19,2/24A446",
            @"iPhone19,4/24A94425",
            @"iPhone19,4/24C65",
        ];

        for (size_t i = 0; i < count; ++i) {
            const KRWTargetProfile *profile = &kProfiles[i];
            NSString *machine = @(profile->machine);
            NSString *build = @(profile->build);
            NSString *pair = [NSString stringWithFormat:@"%@/%@", machine, build];
            check([expected containsObject:pair],
                  [NSString stringWithFormat:@"unexpected profile pair %@", pair]);
            check(strcasecmp(profile->machine, "iPhone16,1") != 0,
                  [NSString stringWithFormat:@"forbidden machine in table at %zu", i]);
            check(KRWTargetProfileFind(machine, build) == profile,
                  [NSString stringWithFormat:@"lookup did not return profile %@", pair]);
            check([KRWTargetProfileName(profile) isEqualToString:@(profile->identifier)],
                  [NSString stringWithFormat:@"name mismatch for %@", pair]);
        }

        // No duplicates.
        for (size_t i = 0; i < count; ++i) {
            for (size_t j = i + 1; j < count; ++j) {
                BOOL same = strcmp(kProfiles[i].machine, kProfiles[j].machine) == 0 &&
                    strcmp(kProfiles[i].build, kProfiles[j].build) == 0;
                check(!same, @"duplicate machine/build pair in table");
            }
        }

        BOOL guardOrder = GuardOrderOK();

        // Unknown pairs, including iPhone16,1 with any build number.
        NSArray<NSArray<NSString *> *> *unknown = @[
            @[@"iPhone16,1", @"24A446"],
            @[@"iPhone16,1", @"24B156"],
            @[@"iPhone16,1", @"24A94425"],
            @[@"iPhone16,1", @"24C65"],
            @[@"iPhone16,1", @"27.0.1"],
            @[@"iPhone12,1", @"24C65"],
            @[@"iPhone12,3", @"24A446"],
            @[@"iPhone12,8", @"24C65"],
            @[@"iPhone19,2", @"24C65"],
            @[@"iPhone19,2", @"24B156"],
            @[@"iPhone19,4", @"24A446"],
            @[@"iPad16,1", @"24A446"],
            @[@"unknown", @"unknown"],
        ];
        for (NSArray<NSString *> *pair in unknown) {
            const KRWTargetProfile *profile =
                KRWTargetProfileFind(pair[0], pair[1]);
            check(profile == NULL,
                  [NSString stringWithFormat:@"unknown pair resolved: %@/%@",
                      pair[0], pair[1]]);
            check([KRWTargetProfileName(profile) isEqualToString:@"unsupported"],
                  [NSString stringWithFormat:@"unsupported name mismatch for %@/%@",
                      pair[0], pair[1]]);
        }

        // Every build in the table paired with iPhone16,1 must fail.
        for (size_t i = 0; i < count; ++i) {
            NSString *build = @(kProfiles[i].build);
            const KRWTargetProfile *profile =
                KRWTargetProfileFind(@"iPhone16,1", build);
            check(profile == NULL,
                  [NSString stringWithFormat:@"iPhone16,1/%@ resolved", build]);
            check([KRWTargetProfileName(profile) isEqualToString:@"unsupported"],
                  [NSString stringWithFormat:@"iPhone16,1/%@ is not unsupported", build]);
        }

        // Required failure-case groups.
        ExpectUnsupported(@"iPhone99,1", @"24B156",
                          @"unknown_device_identifier", @"iPhone99,1/24B156", guardOrder);
        ExpectUnsupported(@"Pixel9", @"24A446",
                          @"unknown_device_identifier", @"Pixel9/24A446", guardOrder);
        ExpectUnsupported(@"iPhone19,4", @"99Z999",
                          @"known_device_unknown_build", @"iPhone19,4/99Z999", guardOrder);
        ExpectUnsupported(@"iPhone12,8", @"24A999",
                          @"known_device_unknown_build", @"iPhone12,8/24A999", guardOrder);
        ExpectUnsupported(@"iPhone19,2", @"24C65",
                          @"known_device_unknown_build", @"iPhone19,2/24C65", guardOrder);
        ExpectUnsupported(@"", @"",
                          @"empty_identification", @"<empty>/<empty>", guardOrder);
        ExpectUnsupported(@"iPhone19,4", @"",
                          @"empty_identification", @"iPhone19,4/<empty>", guardOrder);
        ExpectUnsupported(@"", @"24A94425",
                          @"empty_identification", @"<empty>/24A94425", guardOrder);
        ExpectUnsupported(nil, @"24A94425",
                          @"failed_identification", @"nil/24A94425", guardOrder);
        ExpectUnsupported(@"iPhone19,4", nil,
                          @"failed_identification", @"iPhone19,4/nil", guardOrder);
        ExpectUnsupported(nil, nil,
                          @"failed_identification", @"nil/nil", guardOrder);
        ExpectUnsupported(@" iPhone19,4", @"24A94425",
                          @"malformed_target_information", @"space_prefix", guardOrder);
        ExpectUnsupported(@"iPhone19,4 ", @"24A94425",
                          @"malformed_target_information", @"space_suffix", guardOrder);
        ExpectUnsupported(@"iPhone19,4\n", @"24A94425",
                          @"malformed_target_information", @"newline", guardOrder);
        ExpectUnsupported(@"iphone19,4", @"24A94425",
                          @"malformed_target_information", @"lowercase_machine", guardOrder);
        ExpectUnsupported(@"iPhone19,4", @"24a94425",
                          @"malformed_target_information", @"lowercase_build", guardOrder);
        ExpectUnsupported(@"unavailable", @"unavailable",
                          @"unavailable_target_information", @"unavailable/unavailable", guardOrder);
        ExpectUnsupported(@"iPhone19,4", @"unavailable",
                          @"unavailable_target_information", @"iPhone19,4/unavailable", guardOrder);
        ExpectUnsupported(@"iPhone19,4", @"24A94425;drop",
                          @"malformed_target_information", @"suffix_injection", guardOrder);

        if (gFailures == 0) {
            printf("PASS: 8 supported pairs resolve, iPhone16,1 is absent, "
                   "unknown pairs return unsupported\n");
            printf("UNKNOWN_PAIR iPhone16,1/27.0.1 -> profile=NULL name=%s\n",
                   KRWTargetProfileName(NULL).UTF8String);
            return 0;
        }
        fprintf(stderr, "FAIL: %d checks failed\n", gFailures);
        return 1;
    }
}

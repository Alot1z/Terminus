// Host-side negative test for the real target-profile lookup.
//
// Compile on macOS:
//   clang -fobjc-arc -framework Foundation -I sources/krw \
//     tests/test_target_profile.m -o build/test-target-profile
//
// This test runs KRWTargetProfileFind, the lookup the app calls in
// sources/krw/krw.m. It checks that all 8 supported pairs resolve, that
// iPhone16,1 never appears in the table, and that unknown pairs return the
// documented unsupported result: a NULL profile and the name "unsupported".
// It does not prove runtime behaviour on a device.

#import <Foundation/Foundation.h>
#import <string.h>

#include "../sources/krw/target_profile.m"

static int gFailures = 0;

static void check(BOOL condition, NSString *message) {
    if (!condition) {
        fprintf(stderr, "FAIL: %s\n", message.UTF8String);
        gFailures += 1;
    }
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

# Keep JNI bridge class and all native method signatures intact under R8.
-keep class local.anchorvault.mobile.AnchorNativeCrypto {
    *;
}
-keepclasseswithmembernames,includedescriptorclasses class * {
    native <methods>;
}

# Keep Android manifest components instantiated by the OS.
-keep public class local.anchorvault.mobile.AnchorAutofillService { *; }
-keep public class local.anchorvault.mobile.AnchorAutofillUnlockActivity { *; }
-keep public class local.anchorvault.mobile.harness.HarnessMainActivity { *; }
-keep public class local.anchorvault.mobile.harness.AutofillTargetActivity { *; }

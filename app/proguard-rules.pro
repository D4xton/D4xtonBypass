# Minification is disabled for the release build. These rules are kept for
# future releases that enable R8.

# JNI entry points in libc3ck.so.
-keep class com.c3ck.bypass.FridaNative { *; }

# Material Components / AndroidX use reflection in a few places.
-keep class com.google.android.material.** { *; }
-dontwarn com.google.android.material.**
-dontwarn androidx.**

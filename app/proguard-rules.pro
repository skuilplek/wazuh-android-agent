# Room entities and DAOs are handled by the Room compiler; nothing extra needed yet.
-keep class io.github.hannescoetzee.wazuhagent.protocol.** { *; }

# Compile-time annotations referenced by Tink (via androidx.security:security-crypto).
-dontwarn com.google.errorprone.annotations.CanIgnoreReturnValue
-dontwarn com.google.errorprone.annotations.CheckReturnValue
-dontwarn com.google.errorprone.annotations.Immutable
-dontwarn com.google.errorprone.annotations.RestrictedApi
-dontwarn javax.annotation.Nullable
-dontwarn javax.annotation.concurrent.GuardedBy

# Started by name, in a process of its own, by Shizuku.
-keep class io.github.hannescoetzee.wazuhagent.deep.DeepReader { *; }

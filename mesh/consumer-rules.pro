# Freedom Mesh SDK — R8 rules applied to apps that depend on the library.

# Protocol and domain types are encoded by hand, logged with toString() and used
# as map keys; keep them intact so equality and diagnostics stay meaningful.
-keep class com.neomambi.freedom.mesh.protocol.** { *; }
-keep class com.neomambi.freedom.mesh.domain.** { *; }
-keep class com.neomambi.freedom.mesh.core.IncomingChatMessage { *; }
-keep class com.neomambi.freedom.mesh.core.ReceivedAttachment { *; }
-keep class com.neomambi.freedom.mesh.core.FileTooLargeException { *; }

# Bluetooth callbacks are invoked by the Android framework.
-keep class * extends android.bluetooth.BluetoothGattCallback { *; }
-keep class * extends android.bluetooth.le.ScanCallback { *; }
-keep class * extends android.bluetooth.BluetoothGattServerCallback { *; }
-keep class * extends android.bluetooth.le.AdvertiseCallback { *; }

# EncryptedSharedPreferences loads Tink classes by reflection.
-keep class androidx.security.crypto.** { *; }
-keep class com.google.crypto.tink.** { *; }
-dontwarn com.google.crypto.tink.**

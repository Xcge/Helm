# Surfing APK R8/ProGuard 规则
# 保留 kotlinx.serialization 协议模型，防止反射序列化丢失字段
-keepattributes *Annotation*, InnerClasses
-dontnote kotlinx.serialization.AnnotationsKt
-keepclassmembers class kotlinx.serialization.json.** {
    *** Companion;
}
-keepclasseswithmembers class kotlinx.serialization.json.** {
    kotlinx.serialization.KSerializer serializer(...);
}
-keep,includedescriptorclasses class com.surfing.app.core.proto.**$$serializer { *; }
-keepclassmembers class com.surfing.app.core.proto.** {
    *** Companion;
}
-keepclasseswithmembers class com.surfing.app.core.proto.** {
    kotlinx.serialization.KSerializer serializer(...);
}
-keep,includedescriptorclasses class com.surfing.app.core.ipc.**$$serializer { *; }
-keepclassmembers class com.surfing.app.core.ipc.** {
    *** Companion;
}
-keepclasseswithmembers class com.surfing.app.core.ipc.** {
    kotlinx.serialization.KSerializer serializer(...);
}

# Keep Gson-serialized domain routing models under R8 minification (consumerRelease).
-keep class com.mikevpn.client.policy.DomainRule { *; }
-keep class com.mikevpn.client.policy.DomainAction { *; }

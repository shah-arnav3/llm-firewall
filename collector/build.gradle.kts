// llm-firewall collector: receives Captures from llmfw-proxy over a Unix socket.
// Parsing, labelling, detection and storage are added as they are built.

plugins {
    java
    application
    id("com.google.protobuf") version "0.10.0"
}

group = "dev.llmfirewall"
version = "0.1.0"

java {
    toolchain {
        languageVersion.set(JavaLanguageVersion.of(21))
    }
}

// protobuf-java must match the protoc that generates the Java sources.
val protobufVersion = "4.36.2"

dependencies {
    // Wire contract, generated from ../proto/capture.proto. Plain protobuf, no gRPC.
    implementation("com.google.protobuf:protobuf-java:$protobufVersion")
    // JSON bodies, read into trees with stream limits.
    implementation("com.fasterxml.jackson.core:jackson-databind:2.22.3")
    // llm-firewall.yaml, read with SafeConstructor only.
    implementation("org.yaml:snakeyaml:2.7")
    // Content-Encoding: br. Google's pure-Java decoder, so hostile input never reaches native code.
    implementation("org.brotli:dec:0.1.2")
    // Content-Encoding: zstd. The reference C decoder (continuously fuzzed by OSS-Fuzz) over JNI.
    implementation("com.github.luben:zstd-jni:1.5.7-23")
    // PII patterns, built-in and user-supplied. Linear-time matching, so no pattern can hang a worker.
    implementation("com.google.re2j:re2j:1.8")
    // HTML in segments, parsed leniently with source positions to find text a browser would hide.
    implementation("org.jsoup:jsoup:1.23.2")
    // Events and findings, in one local file. Bundles the SQLite library.
    implementation("org.xerial:sqlite-jdbc:3.54.1.0")

    testImplementation(platform("org.junit:junit-bom:6.1.3"))
    testImplementation("org.junit.jupiter:junit-jupiter")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

sourceSets {
    main {
        proto {
            srcDir("../proto")
        }
    }
}

protobuf {
    protoc {
        artifact = "com.google.protobuf:protoc:$protobufVersion"
    }
}

application {
    mainClass.set("dev.llmfirewall.collector.CollectorMain")
    applicationName = "llmfw-collector"
}

tasks.withType<JavaCompile>().configureEach {
    options.release.set(21)
    options.compilerArgs.addAll(listOf("-Xlint:all", "-Werror"))
}

tasks.test {
    useJUnitPlatform()
}

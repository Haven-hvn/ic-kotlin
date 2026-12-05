import org.jetbrains.kotlin.gradle.dsl.ExplicitApiMode
import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import org.jetbrains.kotlin.gradle.tasks.KotlinCompile

plugins {
    alias(libs.plugins.kotlin.jvm) apply false
    alias(libs.plugins.binary.compatibility)
    alias(libs.plugins.vanniktech.maven.publish) apply false
}

apiValidation {
    // Aggregation-only and non-published projects have no API surface of their own.
    ignoredProjects += listOf("ic-kotlin", "ic-kotlin-bom", "samples")
}

allprojects {
    group = "io.github.haven-hvn"
    version = "0.3.0"
}

subprojects {
    plugins.withId("org.jetbrains.kotlin.jvm") {
        extensions.configure<org.jetbrains.kotlin.gradle.dsl.KotlinJvmProjectExtension> {
            jvmToolchain(21)
            if (project.name != "samples") {
                explicitApi = ExplicitApiMode.Strict
            }
            compilerOptions {
                // Android minSdk 24 consumes Java 8 bytecode without desugaring.
                jvmTarget.set(JvmTarget.JVM_1_8)
                freeCompilerArgs.add("-Xjdk-release=1.8")
            }
        }
        extensions.configure<JavaPluginExtension> {
            sourceCompatibility = JavaVersion.VERSION_1_8
            targetCompatibility = JavaVersion.VERSION_1_8
        }
        tasks.withType<Test>().configureEach {
            useJUnitPlatform()
            maxHeapSize = "2g"
        }
    }
}

subprojects {
    plugins.withId("signing") {
        extensions.configure<org.gradle.plugins.signing.SigningExtension> {
            useGpgCmd()
        }
        // Allow local `./gradlew publishToMavenLocal` without a GPG key while keeping
        // Maven Central releases strictly signed.
        tasks.withType<org.gradle.plugins.signing.Sign>().configureEach {
            val requested = gradle.startParameter.taskNames
            val wantsMavenCentral = requested.any { it.contains("MavenCentral", ignoreCase = true) }
            if (!wantsMavenCentral && requested.any { it.contains("MavenLocal", ignoreCase = true) }) {
                enabled = false
            }
        }
    }
}
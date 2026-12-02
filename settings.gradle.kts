pluginManagement {
    repositories {
        gradlePluginPortal()
        mavenCentral()
    }
}

dependencyResolutionManagement {
    repositories {
        mavenCentral()
    }
}

rootProject.name = "ic-kotlin"

include(
    ":ic-cbor",
    ":ic-candid",
    ":ic-crypto-bls12381",
    ":ic-crypto-vetkd",
    ":ic-crypto-fee",
    ":ic-crypto-certification",
    ":ic-agent",
    ":ic-android-adapters",
    ":ic-kotlin",
    ":ic-kotlin-bom",
    ":samples",
)

project(":ic-kotlin").projectDir = file("ic-kotlin-umbrella")

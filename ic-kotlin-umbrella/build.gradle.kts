// The umbrella "god-jar": zero sources, pure dependency aggregation.
plugins {
    alias(libs.plugins.kotlin.jvm)
    alias(libs.plugins.vanniktech.maven.publish)
}

mavenPublishing {
    publishToMavenCentral(automaticRelease = true)
    signAllPublications()

    coordinates(group.toString(), project.name, version.toString())

    pom {
        name.set(project.name)
        description.set("Kotlin library for the Internet Computer — ${project.name}")
        inceptionYear.set("2026")
        url.set("https://github.com/Haven-hvn/ic-kotlin")
        licenses {
            license {
                name.set("Apache License 2.0")
                url.set("https://www.apache.org/licenses/LICENSE-2.0")
            }
        }
        developers {
            developer {
                id.set("haven")
                name.set("Haven")
                url.set("https://github.com/Haven-hvn")
            }
        }
        scm {
            url.set("https://github.com/Haven-hvn/ic-kotlin")
            connection.set("scm:git:git://github.com/Haven-hvn/ic-kotlin.git")
            developerConnection.set("scm:git:ssh://github.com/Haven-hvn/ic-kotlin.git")
        }
    }
}

dependencies {
    api(project(":ic-agent"))
    api(project(":ic-candid"))
    api(project(":ic-cbor"))
    api(project(":ic-crypto-bls12381"))
    api(project(":ic-crypto-vetkd"))
    api(project(":ic-crypto-fee"))
    api(project(":ic-crypto-certification"))
    api(project(":ic-android-adapters"))
}

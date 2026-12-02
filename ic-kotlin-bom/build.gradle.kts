plugins {
    `java-platform`
    alias(libs.plugins.vanniktech.maven.publish)
}

mavenPublishing {
    publishToMavenCentral(automaticRelease = true)
    signAllPublications()

    coordinates(group.toString(), "ic-kotlin-bom", version.toString())

    pom {
        name.set("ic-kotlin-bom")
        description.set("Bill of Materials for ic-kotlin — aligns versions for all io.github.haven-hvn modules")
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
    constraints {
        api(project(":ic-agent"))
        api(project(":ic-candid"))
        api(project(":ic-cbor"))
        api(project(":ic-crypto-bls12381"))
        api(project(":ic-crypto-vetkd"))
        api(project(":ic-crypto-fee"))
        api(project(":ic-crypto-certification"))
        api(project(":ic-android-adapters"))
        api(project(":ic-kotlin"))
    }
}

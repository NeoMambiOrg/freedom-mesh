import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    alias(libs.plugins.kotlin.multiplatform)
    alias(libs.plugins.android.kotlin.multiplatform.library)
    `maven-publish`
}

group = providers.gradleProperty("GROUP").get()
version = providers.gradleProperty("VERSION_NAME").get()

kotlin {
    android {
        namespace = "com.neomambi.freedom.mesh"
        compileSdk = libs.versions.android.compileSdk.get().toInt()
        minSdk = libs.versions.android.minSdk.get().toInt()
        compilerOptions {
            jvmTarget.set(JvmTarget.JVM_17)
        }
        withHostTest {
            isReturnDefaultValues = true
        }
        optimization {
            consumerKeepRules.apply {
                publish = true
                file("consumer-rules.pro")
            }
        }
    }

    iosArm64()
    iosSimulatorArm64()

    compilerOptions {
        freeCompilerArgs.add("-Xexpect-actual-classes")
    }

    sourceSets {
        commonMain.dependencies {
            api(libs.kotlinx.coroutines.core)
            api(libs.kotlinx.datetime)
            api(libs.ktor.client.core)
            api(libs.multiplatformSettings)
            implementation(libs.ktor.client.websockets)
            implementation(libs.cryptography.core)
        }
        commonTest.dependencies {
            implementation(libs.kotlin.test)
            implementation(libs.kotlinx.coroutines.test)
        }
        androidMain.dependencies {
            implementation(libs.androidx.security.crypto)
            implementation(libs.cryptography.provider.jdk)
        }
        iosMain.dependencies {
            implementation(libs.cryptography.provider.apple)
        }
    }
}

publishing {
    publications.withType<MavenPublication>().configureEach {
        pom {
            name.set("Freedom Mesh SDK")
            description.set(
                "Kotlin Multiplatform library for offline, end-to-end encrypted messaging over a " +
                    "Bluetooth Low Energy mesh, with an optional internet relay."
            )
            url.set("https://github.com/NeoMambiOrg/freedom-mesh")
            licenses {
                license {
                    name.set("GNU General Public License v3.0 or later")
                    url.set("https://www.gnu.org/licenses/gpl-3.0.txt")
                    distribution.set("repo")
                }
            }
            developers {
                developer {
                    id.set("OrelvisL")
                    name.set("OrelvisL")
                    email.set("orelvis15@gmail.com")
                    organization.set("Neo Mambi, LLC")
                }
            }
            scm {
                url.set("https://github.com/NeoMambiOrg/freedom-mesh")
                connection.set("scm:git:https://github.com/NeoMambiOrg/freedom-mesh.git")
                developerConnection.set("scm:git:ssh://git@github.com/NeoMambiOrg/freedom-mesh.git")
            }
            issueManagement {
                system.set("GitHub")
                url.set("https://github.com/NeoMambiOrg/freedom-mesh/issues")
            }
        }
    }
    repositories {
        // Static Maven layout that the release workflow commits to the gh-pages branch.
        maven {
            name = "pages"
            url = uri(layout.buildDirectory.dir("pages-maven"))
        }
    }
}

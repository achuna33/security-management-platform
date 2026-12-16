package com.codeaudit.code_audit_backend.utils.archive;

public enum ArchiveFormat {
    JAR,
    ZIP,
    RAR,
    WAR,
    EAR,
    APK,
    AAR,
    /** 纯 tar（未压缩）。 */
    TAR,
    /** tar.gz / tgz。 */
    TAR_GZ,
    /** tar.bz2 / tbz2。 */
    TAR_BZ2,
    /** tar.xz / txz。 */
    TAR_XZ,
    /** 7z。 */
    SEVEN_Z,
    UNKNOWN
}

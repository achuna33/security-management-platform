import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import stat
import unicodedata
import zipfile


DOCUMENT_LIMIT = 16 * 1024 * 1024
FILE_LIMIT = 2 * 1024 * 1024
ARCHIVE_LIMIT = 32 * 1024 * 1024
EXPANDED_LIMIT = 64 * 1024 * 1024


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def sha256(content):
    return hashlib.sha256(content).hexdigest()


def read_document(filename):
    def unique_object(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "DUPLICATE_JSON_KEY")
            result[key] = value
        return result

    def invalid_constant(value):
        raise ValueError("NONFINITE_JSON_NUMBER")

    with open(filename, "rb") as stream:
        content = stream.read(DOCUMENT_LIMIT + 1)
    require(len(content) <= DOCUMENT_LIMIT, "INPUT_DOCUMENT_LIMIT")
    document = json.loads(content.decode("utf-8"), object_pairs_hook=unique_object, parse_constant=invalid_constant)
    pending = [(document, 0)]
    count = 0
    while pending:
        value, depth = pending.pop()
        count += 1
        require(depth <= 48 and count <= 250000, "DOCUMENT_STRUCTURE_LIMIT")
        if isinstance(value, dict):
            pending.extend((item, depth + 1) for item in value.values())
        elif isinstance(value, list):
            pending.extend((item, depth + 1) for item in value)
        elif isinstance(value, float):
            require(float("-inf") < value < float("inf"), "NONFINITE_JSON_NUMBER")
    return document


def source_path(value):
    require(isinstance(value, str) and 0 < len(value) <= 2048, "NON_CANONICAL_SOURCE_PATH")
    require(not any(ord(character) < 32 or ord(character) == 127 for character in value), "NON_CANONICAL_SOURCE_PATH")
    require(value == value.strip() and "\\" not in value and ":" not in value, "NON_CANONICAL_SOURCE_PATH")
    parsed = PurePosixPath(value)
    require(not parsed.is_absolute() and str(parsed) == value and value != "." and ".." not in parsed.parts, "NON_CANONICAL_SOURCE_PATH")
    require(unicodedata.normalize("NFC", value) == value, "NON_CANONICAL_SOURCE_PATH")
    return value


class ArtifactSet:
    def __init__(self, directory):
        self.directory = Path(directory)
        require(self.directory.is_dir(), "ARTIFACT_DIRECTORY_REQUIRED")
        self.documents = {}
        self.sources = {}
        self.coordinates = {}
        self.coordinate_work = 0
        self.expanded_bytes = 0
        self.receipt_checks = {}
        self.delivery_bytes = 0

    def verify(self, case):
        identity = case["artifactSha256"]
        archive_path = self.directory / (identity + ".zip")
        require(not archive_path.is_symlink(), "ARTIFACT_SYMLINK")
        if identity not in self.documents:
            with archive_path.open("rb") as stream:
                content = stream.read(ARCHIVE_LIMIT + 1)
            require(len(content) <= ARCHIVE_LIMIT, "ARCHIVE_BYTE_LIMIT")
            require(sha256(content) == identity, "ARTIFACT_BYTES_MISMATCH")
            members = {}
            aliases = set()
            with zipfile.ZipFile(io.BytesIO(content)) as archive:
                infos = archive.infolist()
                require(0 < len(infos) <= 1000, "ARCHIVE_MEMBER_LIMIT")
                for info in infos:
                    require(info.orig_filename == info.filename, "ARCHIVE_TRUNCATED_MEMBER_NAME")
                    name = source_path(info.filename)
                    alias = name.casefold()
                    require(alias not in aliases, "ARCHIVE_DUPLICATE_OR_ALIAS")
                    aliases.add(alias)
                    mode = stat.S_IFMT(info.external_attr >> 16)
                    require(not info.is_dir() and mode in {0, stat.S_IFREG}, "ARCHIVE_NONREGULAR_MEMBER")
                    require(not info.flag_bits & 1 and info.compress_type in {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}, "ARCHIVE_ENCODING")
                    require(0 <= info.file_size <= FILE_LIMIT, "SOURCE_FILE_LIMIT")
                    self.expanded_bytes += info.file_size
                    require(self.expanded_bytes <= EXPANDED_LIMIT, "ARCHIVE_CUMULATIVE_EXPANSION_LIMIT")
                    with archive.open(info) as stream:
                        raw = stream.read(FILE_LIMIT + 1)
                    require(len(raw) == info.file_size and len(raw) <= FILE_LIMIT, "SOURCE_FILE_SIZE_MISMATCH")
                    members[name] = sha256(raw)
                    source = raw.decode("utf-8")
                    lines = source.split("\n")
                    offsets = []
                    offset = 0
                    for line in lines:
                        offsets.append(offset)
                        offset += len(line) + 1
                    self.sources[identity, name] = source, lines, offsets
            self.documents[identity] = members
        require(self.documents[identity] == case["sources"], "ARCHIVE_SOURCE_MANIFEST_MISMATCH")

    def offset(self, artifact_digest, filename, line_number, column):
        identity = artifact_digest, filename
        require(identity in self.sources, "ARCHIVE_SOURCE_UNVERIFIED")
        coordinate = identity, line_number, column
        if coordinate not in self.coordinates:
            require(len(self.coordinates) < 20000, "SOURCE_COORDINATE_LIMIT")
            source, lines, offsets = self.sources[identity]
            require(type(line_number) is int and 1 <= line_number <= len(lines), "SOURCE_LINE_OUT_OF_RANGE")
            require(type(column) is int and column > 0, "SOURCE_COLUMN_OUT_OF_RANGE")
            line = lines[line_number - 1]
            self.coordinate_work += len(line) * 2
            require(self.coordinate_work <= EXPANDED_LIMIT, "SOURCE_COORDINATE_WORK_LIMIT")
            units = line.encode("utf-16-le")
            end = (column - 1) * 2
            require(end <= len(units), "SOURCE_COLUMN_OUT_OF_RANGE")
            try:
                prefix = units[:end].decode("utf-16-le")
            except UnicodeDecodeError as error:
                raise ValueError("SOURCE_COLUMN_SPLITS_SURROGATE") from error
            self.coordinates[coordinate] = offsets[line_number - 1] + len(prefix)
        return self.coordinates[coordinate]

    def fragment(self, artifact_digest, filename, interval):
        start = self.offset(artifact_digest, filename, interval["startLine"], interval["startColumn"])
        end = self.offset(artifact_digest, filename, interval["endLine"], interval["endColumnExclusive"])
        require(start < end, "EMPTY_OR_REVERSED_SOURCE_RANGE")
        return self.sources[artifact_digest, filename][0][start:end]

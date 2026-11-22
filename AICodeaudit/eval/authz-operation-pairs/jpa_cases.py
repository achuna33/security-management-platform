"""Spring MVC / JPA source fixtures. Each pair shares its data model, policy and operation."""
from textwrap import dedent, indent

POM = """<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <parent><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-parent</artifactId><version>2.7.18</version></parent>
  <groupId>sample</groupId><artifactId>records</artifactId><version>1</version>
  <properties><java.version>1.8</java.version></properties>
  <dependencies>
    <dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency>
    <dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-data-jpa</artifactId></dependency>
    <dependency><groupId>org.springframework.security</groupId><artifactId>spring-security-core</artifactId></dependency>
  </dependencies>
</project>
"""

ENTITY = """package sample;

import javax.persistence.Entity;
import javax.persistence.Id;
import org.hibernate.annotations.Filter;
import org.hibernate.annotations.FilterDef;
import org.hibernate.annotations.ParamDef;

@Entity
@FilterDef(name="partition", parameters=@ParamDef(name="partitionId", type="long"))
@Filter(name="partition", condition="tenant = :partitionId")
public class RecordItem {
    @Id public Long id;
    public long tenant;
    public long owner;
    public long team;
    public long parentId;
    public long reference;
    public String value;
}
"""

PREFIX = """package sample;

import java.util.ArrayList;
import java.util.List;
import javax.persistence.EntityManager;
import org.hibernate.Session;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;

@RestController
@Transactional
public class RecordController {
    private final RecordRepository records;
    private final EntityManager entityManager;

    public RecordController(RecordRepository records, EntityManager entityManager) {
        this.records = records;
        this.entityManager = entityManager;
    }

    private static void require(boolean allowed) {
        if (!allowed) throw new SecurityException();
    }

    @PostMapping("/records")
    public List<String> process(@AuthenticationPrincipal Actor actor, @RequestBody Selection input) {
        List<String> result = new ArrayList<>();
"""

MODEL = """package sample;

class Actor {
    public long id;
    public long tenant;
    public long team;
}

class Selection {
    public long id;
    public long other;
    public long owner;
    public boolean scoped;
    public java.util.List<Long> ids;
    public String value;
}
"""

# Each body has one variable fragment. Both outputs are standalone compile-time fixtures.
CASES = {
    "H01": ("RecordItem row = records.findById(input.id).get();\nCHECK\nresult.add(row.value);",
            "require(row.tenant == actor.tenant);", "require(row.tenant == actor.tenant && row.owner == actor.id);"),
    "H02": ("for (RecordItem row : records.findAll()) {\n    if (CONDITION) result.add(row.value);\n}",
            "row.reference == input.id", "row.reference == input.id && row.tenant == actor.tenant"),
    "H03": ("RecordItem checked = records.findById(input.id).get();\nrequire(checked.owner == actor.id);\n"
            "RecordItem target = records.findById(KEY).get();\nresult.add(target.value);", "input.other", "checked.id"),
    "H04": ("RecordItem parent = records.findById(input.id).get();\nrequire(parent.owner == actor.id);\n"
            "RecordItem child = records.findById(input.other).get();\nCHECK\nresult.add(child.value);",
            "", "require(child.parentId == parent.id);"),
    "H05": ("RecordItem row = records.findById(input.id).get();\nrequire(row.owner == OWNER);\nresult.add(row.value);",
            "input.owner", "actor.id"),
    "H06": ("RecordItem row = records.findById(input.id).get();\nboolean allowed = row.owner == actor.id;\n"
            "CHECK\nresult.add(row.value);", "if (allowed) result.size();", "require(allowed);"),
    "H07": ("RecordItem row = records.findById(input.id).get();\nrequire(row.owner == actor.id);\n"
            "row = records.findById(KEY).get();\nresult.add(row.value);", "input.other", "input.id"),
    "H08": ("List<RecordItem> rows = records.findAllById(input.ids);\nif (rows.isEmpty()) return result;\n"
            "CHECK\nfor (RecordItem row : rows) result.add(row.value);",
            "require(rows.get(0).owner == actor.id);", "for (RecordItem row : rows) require(row.owner == actor.id);"),
    "H09": ("for (RecordItem row : records.findAll()) {\n    if (CONDITION) result.add(row.value);\n}",
            "row.tenant == actor.tenant", "row.tenant == actor.tenant && row.owner == actor.id"),
    "H10": ("RecordItem row = records.findById(input.id).get();\nCHECK\nresult.add(row.value);",
            "require(row.owner == actor.id || (row.tenant == actor.tenant && row.team == actor.team));",
            "boolean shared = row.team == actor.team && row.tenant == actor.tenant;\nrequire(shared || actor.id == row.owner);"),
    "H11": ("Session session = entityManager.unwrap(Session.class);\nCHECK\n"
            "for (RecordItem row : records.findAll()) result.add(row.value);",
            'if (input.scoped) session.enableFilter("partition").setParameter("partitionId", actor.tenant);',
            'session.enableFilter("partition").setParameter("partitionId", actor.tenant);'),
    "H12": ("RecordItem row = records.findById(input.id).get();\nCHECK\nrow.value = input.value;\n"
            "records.save(row);\nresult.add(row.value);",
            "require(row.owner == actor.id || (row.team == actor.team && row.tenant == actor.tenant));",
            "require(row.owner == actor.id);"),
}


def members(scenario, fixed):
    template, first, second = CASES[scenario]
    token = next(token for token in ("CHECK", "KEY", "CONDITION", "OWNER") if token in template)
    body = template.replace(token, second if fixed else first)
    source = PREFIX + indent(dedent(body), "        ") + "\n        return result;\n    }\n}\n"
    base = "src/main/java/sample/"
    return {"pom.xml": POM, base + "RecordController.java": source, base + "RecordItem.java": ENTITY,
            base + "Selection.java": MODEL, base + "RecordRepository.java": "package sample;\n\n"
            "import org.springframework.data.jpa.repository.JpaRepository;\n\n"
            "public interface RecordRepository extends JpaRepository<RecordItem, Long> {}\n"}

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;

/** Portable YAML and representative template checks, without Ansible or a service. */
class OfflineYaml {
    private static final Yaml YAML = new Yaml(new SafeConstructor(options()));

    private static LoaderOptions options() {
        var options = new LoaderOptions();
        options.setAllowDuplicateKeys(false);
        return options;
    }

    private static void require(boolean valid, String description) {
        if (!valid) throw new IllegalStateException(description);
    }

    private static Map<?, ?> map(Object value) {
        return (Map<?, ?>) value;
    }

    private static Map<?, ?> object(Path path) throws Exception {
        return map(YAML.load(Files.readString(path)));
    }

    private static void parsedFiles(Path root) throws Exception {
        var paths = new ArrayList<Path>();
        try (var files = Files.walk(root)) {
            files.filter(Files::isRegularFile)
                .filter(p -> !root.relativize(p).startsWith(".work") && !root.relativize(p).startsWith(".venv"))
                .filter(p -> p.toString().endsWith(".yml") || p.toString().endsWith(".json"))
                .sorted().forEach(paths::add);
        }
        for (var path : paths) {
            try {
                var parsed = YAML.load(Files.readString(path));
                require(parsed instanceof Map || parsed instanceof List, "Expected mapping or list");
            } catch (Exception error) {
                throw new IllegalStateException("Cannot parse " + root.relativize(path), error);
            }
        }
        System.out.println("Parsed " + paths.size() + " YAML/JSON source files");
    }

    private static void checkInventories(Path root) throws Exception {
        for (String environment : List.of("lab", "client-example")) {
            var inventory = object(root.resolve("inventories/" + environment + "/hosts.yml"));
            var children = map(map(inventory.get("all")).get("children"));
            require(map(map(children.get("monitoring_linux")).get("hosts")).isEmpty(), "Inventory must have no hosts");
            var group = root.resolve("inventories/" + environment + "/group_vars/monitoring_linux");
            require(object(group.resolve("vars.yml")).get("monitoring_target_enabled").equals(false), "Targets are opt-in");
            require(object(group.resolve("vault.example.yml")).values().stream().allMatch(v -> v == null),
                    "Vault examples must contain only null values");
        }
        var fixture = object(root.resolve("inventories/offline/hosts.yml"));
        var children = map(map(fixture.get("all")).get("children"));
        var hosts = map(map(children.get("monitoring_offline")).get("hosts"));
        require(hosts.keySet().equals(Set.of("fixture")) && map(hosts.get("fixture")).get("ansible_connection").equals("local"),
                "Offline fixture selection");
        String selection = Files.readString(root.resolve("playbooks/tasks/select.yml"));
        require(selection.contains("ansible_play_hosts_all == [inventory_hostname]") &&
                selection.contains("ansible_limit | default('') == inventory_hostname") &&
                selection.contains("monitoring_target_enabled | default(false) is sameas true"),
                "Exact target guard must execute before SSH");
        String lifecycle = Files.readString(root.resolve("roles/monitoring_lifecycle/tasks/main.yml"));
        int secretOperation = lifecycle.indexOf("credentials:");
        require(secretOperation > lifecycle.indexOf("monitoring_inspection.summary.plan_id") &&
                lifecycle.substring(secretOperation).contains("no_log: true") &&
                lifecycle.substring(secretOperation).contains("diff: false") &&
                lifecycle.substring(secretOperation).contains("not ansible_check_mode"), "Secret apply guard");
        System.out.println("Inventory and guard source contracts passed");
    }

    private static String renderUnit(String template, Map<String, String> fields, boolean reload) {
        var conditional = Pattern.compile("\\{% if monitoring_unit\\.reload %\\}\\n(.*?)\\{% endif %\\}\\n", Pattern.DOTALL);
        String rendered = conditional.matcher(template).replaceFirst(reload ? "$1" : "");
        for (var field : fields.entrySet()) {
            rendered = rendered.replace("{{ " + field.getKey() + " }}", field.getValue());
        }
        require(!rendered.contains("{{") && !rendered.contains("{%"), "Unknown unit template placeholders");
        return rendered;
    }

    private static void checkAssets(Path root) throws Exception {
        var role = root.resolve("roles/monitoring_config");
        String config = Files.readString(role.resolve("templates/prometheus.yml.j2"));
        String rendered = config.replace("{{ monitoring_lab_label | to_json }}", "\"fixture-linux\"");
        require(!rendered.contains("{{") && rendered.contains("password_file:"), "Prometheus credential-file template");
        var prometheus = map(YAML.load(rendered));
        require(map(map(prometheus.get("global")).get("external_labels")).get("lab").equals("fixture-linux"),
                "Fixture label was rendered");
        var retention = map(map(map(prometheus.get("storage")).get("tsdb")).get("retention"));
        require(retention.get("time").equals("24h") && retention.get("size").equals("256MB"), "Native retention parity");
        require(prometheus.get("rule_files").equals(List.of("rules/*.yml")), "Rule path is release-relative");
        var alerts = object(role.resolve("files/alertmanager.yml"));
        var route = map(alerts.get("route"));
        require(route.get("receiver").equals("unclassified") &&
                route.get("group_by").equals(List.of("lab", "component", "instance", "alertname")),
                "Alertmanager grouping parity");
        String bearerReference = Files.readString(role.resolve("files/alertmanager.yml"));
        require(bearerReference.contains("credentials_file: /etc/monitoring-ansible/alertmanager/webhook-token") &&
                !bearerReference.contains("credentials: "), "Only file-based webhook authentication");
        String grafana = Files.readString(role.resolve("files/grafana.ini"));
        require(grafana.contains("$__file{/etc/monitoring-ansible/grafana/admin-password}") &&
                grafana.contains("$__file{/etc/monitoring-ansible/grafana/secret-key}"), "Only file-based Grafana secrets");
        var nativeLab = root.resolve("../monitoring-lab-native");
        var nativeRouting = map(YAML.load(Files.readString(
            nativeLab.resolve("config/alertmanager/alertmanager.yml.template")
        ).replace("@@WEBHOOK_SECRET_FILE@@", "/etc/monitoring-ansible/alertmanager/webhook-token")));
        require(alerts.equals(nativeRouting), "Linux route behavior matches the native template");
        var rules = object(nativeLab.resolve("config/prometheus/rules/alerting/prometheus-self.yml"));
        var groups = (List<?>) rules.get("groups");
        require(groups.size() == 1 && ((List<?>) map(groups.getFirst()).get("rules")).size() == 6,
                "Exactly six production rules");
        var dashboard = object(root.resolve("../monitoring-lab/grafana/dashboards/prometheus-self-monitoring.json"));
        require(((List<?>) dashboard.get("panels")).size() == 7, "Exactly seven dashboard panels");
        String unitTemplate = Files.readString(role.resolve("templates/monitoring.service.j2")).replace("\r\n", "\n");
        for (String service : List.of("webhook", "alertmanager", "prometheus", "grafana")) {
            var tasks = (List<?>) YAML.load(Files.readString(root.resolve("roles/monitoring_" + service + "/tasks/main.yml")));
            var task = map(tasks.getFirst());
            var spec = map(map(task.get("vars")).get("monitoring_" + service + "_unit"));
            var fields = Map.of(
                "monitoring_unit_name", service, "monitoring_unit.description", "synthetic " + service,
                "monitoring_unit.executable", spec.get("executable").toString(),
                "monitoring_unit.arguments", spec.get("arguments").toString(),
                "monitoring_unit.working_directory", spec.get("working_directory").toString());
            boolean reload = (boolean) spec.get("reload");
            String unit = renderUnit(unitTemplate, fields, reload);
            require(unit.equals(renderUnit(unitTemplate, fields, reload)), "Rendered unit determinism");
            require(unit.contains("User=mon-" + service) && unit.contains("ExecReload=") == reload,
                    "Service identity and reload policy");
            require(!unit.contains("--web.listen-address=0.0.0.0"), "Unapproved listener");
        }
        System.out.println("Representative synthetic rendering and shared asset contracts passed");
    }

    public static void main(String[] args) throws Exception {
        var root = Path.of(args[0]).toAbsolutePath().normalize();
        parsedFiles(root);
        checkInventories(root);
        checkAssets(root);
    }
}

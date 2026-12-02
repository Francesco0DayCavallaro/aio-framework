#include <aio/aio.h>
#include <aio/triage.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include <json-c/json.h>

static char *get_ghidra_install(void) {
    char *env = getenv("GHIDRA_INSTALL_DIR");
    if (env) return strdup(env);
    return NULL;
}

static int run_ghidra_headless(const char *ghidra_install, const char *binary_path,
                                const char *project_dir, const char *project_name,
                                const char *script_path, int timeout_sec) {
    char analyze_headless[512];
    snprintf(analyze_headless, sizeof(analyze_headless), "%s/support/analyzeHeadless", ghidra_install);

    if (access(analyze_headless, X_OK) != 0) return -1;

    pid_t pid = fork();
    if (pid == 0) {
        execl(analyze_headless, "analyzeHeadless", project_dir, project_name,
              "-import", binary_path,
              "-postScript", script_path,
              "-deleteProject", "true",
              (char *)NULL);
        _exit(127);
    }

    int status;
    struct timespec ts = {timeout_sec, 0};
    if (nanosleep(&ts, NULL) == 0) {
        kill(pid, SIGKILL);
        waitpid(pid, &status, 0);
        return -1;  // timeout
    }

    waitpid(pid, &status, 0);
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

static aio_triage_result_t *parse_json_report(const char *json_path) {
    FILE *f = fopen(json_path, "r");
    if (!f) return NULL;

    fseek(f, 0, SEEK_END);
    long len = ftell(f);
    fseek(f, 0, SEEK_SET);

    char *data = malloc(len + 1);
    fread(data, 1, len, f);
    data[len] = '\0';
    fclose(f);

    json_object *root = json_tokener_parse(data);
    free(data);
    if (!root) return NULL;

    aio_triage_result_t *result = calloc(1, sizeof(aio_triage_result_t));
    if (!result) { json_object_put(root); return NULL; }

    json_object *meta, *arch, *endian, *entry;
    if (json_object_object_get_ex(root, "metadata", &meta)) {
        json_object_object_get_ex(meta, "architecture", &arch);
        json_object_object_get_ex(meta, "endianness", &endian);
        json_object_object_get_ex(meta, "entry_point", &entry);
        result->metadata.architecture = arch ? strdup(json_object_get_string(arch)) : NULL;
        result->metadata.endianness = endian ? strdup(json_object_get_string(endian)) : NULL;
        result->metadata.entry_point = entry ? strdup(json_object_get_string(entry)) : NULL;
    }

    json_object *segments;
    if (json_object_object_get_ex(root, "segments", &segments)) {
        result->segments_count = json_object_array_length(segments);
        result->segments = calloc(result->segments_count, sizeof(aio_triage_segment_t));
        for (size_t i = 0; i < result->segments_count; i++) {
            json_object *seg = json_object_array_get_idx(segments, i);
            json_object *name, *start, *end, *size, *perms;
            json_object_object_get_ex(seg, "name", &name);
            json_object_object_get_ex(seg, "start", &start);
            json_object_object_get_ex(seg, "end", &end);
            json_object_object_get_ex(seg, "size", &size);
            json_object_object_get_ex(seg, "permissions", &perms);
            json_object *r, *w, *x;
            json_object_object_get_ex(perms, "read", &r);
            json_object_object_get_ex(perms, "write", &w);
            json_object_object_get_ex(perms, "execute", &x);
            result->segments[i].name = name ? strdup(json_object_get_string(name)) : NULL;
            result->segments[i].start = start ? strtoull(json_object_get_string(start), NULL, 0) : 0;
            result->segments[i].end = end ? strtoull(json_object_get_string(end), NULL, 0) : 0;
            result->segments[i].size = size ? json_object_get_int64(size) : 0;
            result->segments[i].read = r ? json_object_get_boolean(r) : 0;
            result->segments[i].write = w ? json_object_get_boolean(w) : 0;
            result->segments[i].execute = x ? json_object_get_boolean(x) : 0;
        }
    }

    json_object *imports;
    if (json_object_object_get_ex(root, "imports", &imports)) {
        result->imports_count = json_object_array_length(imports);
        result->imports = calloc(result->imports_count, sizeof(aio_triage_import_t));
        for (size_t i = 0; i < result->imports_count; i++) {
            json_object *imp = json_object_array_get_idx(imports, i);
            json_object *name, *addr;
            json_object_object_get_ex(imp, "name", &name);
            json_object_object_get_ex(imp, "address", &addr);
            result->imports[i].name = name ? strdup(json_object_get_string(name)) : NULL;
            result->imports[i].address = addr ? strtoull(json_object_get_string(addr), NULL, 0) : 0;
        }
    }

    json_object *call_sites;
    if (json_object_object_get_ex(root, "call_sites", &call_sites)) {
        result->call_sites_count = json_object_array_length(call_sites);
        result->call_sites = calloc(result->call_sites_count, sizeof(aio_triage_call_site_t));
        for (size_t i = 0; i < result->call_sites_count; i++) {
            json_object *cs = json_object_array_get_idx(call_sites, i);
            json_object *target, *call_addr, *caller;
            json_object_object_get_ex(cs, "target_function", &target);
            json_object_object_get_ex(cs, "call_address", &call_addr);
            json_object_object_get_ex(cs, "caller_function", &caller);
            result->call_sites[i].target_function = target ? strdup(json_object_get_string(target)) : NULL;
            result->call_sites[i].call_address = call_addr ? strtoull(json_object_get_string(call_addr), NULL, 0) : 0;
            result->call_sites[i].caller_function = caller ? strdup(json_object_get_string(caller)) : NULL;
        }
    }

    json_object *sus_strings;
    if (json_object_object_get_ex(root, "suspicious_strings", &sus_strings)) {
        result->suspicious_strings_count = json_object_array_length(sus_strings);
        result->suspicious_strings = calloc(result->suspicious_strings_count, sizeof(aio_triage_suspicious_string_t));
        for (size_t i = 0; i < result->suspicious_strings_count; i++) {
            json_object *s = json_object_array_get_idx(sus_strings, i);
            json_object *addr, *val;
            json_object_object_get_ex(s, "address", &addr);
            json_object_object_get_ex(s, "value", &val);
            result->suspicious_strings[i].address = addr ? strtoull(json_object_get_string(addr), NULL, 0) : 0;
            result->suspicious_strings[i].value = val ? strdup(json_object_get_string(val)) : NULL;
        }
    }

    json_object_put(root);
    return result;
}

aio_error_t aio_triage_run(const aio_triage_config_t *config, aio_triage_result_t **result) {
    if (!config || !config->binary_path || !result) return AIO_ERR_INVAL;

    char *ghidra_install = config->ghidra_install ? strdup(config->ghidra_install) : get_ghidra_install();
    if (!ghidra_install) { aio_set_error(AIO_ERR_INVAL); return AIO_ERR_INVAL; }

    char project_dir[256], project_name[128];
    snprintf(project_dir, sizeof(project_dir), "/tmp/aio_triage_%d", getpid());
    snprintf(project_name, sizeof(project_name), "aio_triage_%s", basename(config->binary_path));

    mkdir(project_dir, 0700);

    /* Copy triage.py script to project dir */
    char script_path[256];
    snprintf(script_path, sizeof(script_path), "%s/triage.py", project_dir);

    /* Embedded triage.py script (simplified version) */
    const char *triage_py =
        "#!/usr/bin/env jython\n"
        "import json\n"
        "from ghidra.app.script import GhidraScript\n"
        "from ghidra.program.model.listing import CodeUnit\n"
        "from ghidra.program.model.symbol import RefType\n"
        "from ghidra.util.task import ConsoleTaskMonitor\n"
        "\n"
        "CRITICAL_FUNCTIONS = {\"strcpy\", \"strcat\", \"sprintf\", \"gets\",\n"
        "    \"memcpy\", \"memmove\", \"system\", \"execve\", \"mmap\", \"ioctl\"}\n"
        "\n"
        "SUSPICIOUS_STRING_PATTERNS = [\"/dev/\", \"/proc/\", \"http://\", \"https://\",\n"
        "    \"%s\", \"%n\"]\n"
        "\n"
        "class TriageScript(GhidraScript):\n"
        "    def __init__(self):\n"
        "        super(TriageScript, self).__init__()\n"
        "        self.results = {\"architecture\": \"\", \"endianness\": \"\",\n"
        "            \"entry_point\": \"\", \"segments\": [], \"imports\": [],\n"
        "            \"call_sites\": [], \"suspicious_strings\": []}\n"
        "\n"
        "    def run(self):\n"
        "        self.collect_metadata()\n"
        "        self.collect_segments()\n"
        "        self.collect_imports_and_calls()\n"
        "        self.collect_strings()\n"
        "        self.write_reports()\n"
        "\n"
        "    def collect_metadata(self):\n"
        "        self.results[\"architecture\"] = str(currentProgram.getLanguage().getProcessor().toString())\n"
        "        self.results[\"endianness\"] = \"little\" if currentProgram.getLanguage().isLittleEndian() else \"big\"\n"
        "        entry = currentProgram.getEntryPoint()\n"
        "        self.results[\"entry_point\"] = \"0x%x\" % entry.getOffset() if entry else \"unknown\"\n"
        "\n"
        "    def collect_segments(self):\n"
        "        memory = currentProgram.getMemory()\n"
        "        for block in memory.getBlocks():\n"
        "            if block.isExecute() or block.isRead() or block.isWrite():\n"
        "                self.results[\"segments\"].append({\n"
        "                    \"name\": block.getName(),\n"
        "                    \"start\": \"0x%x\" % block.getStart().getOffset(),\n"
        "                    \"end\": \"0x%x\" % block.getEnd().getOffset(),\n"
        "                    \"size\": block.getSize(),\n"
        "                    \"permissions\": {\"read\": block.isRead(), \"write\": block.isWrite(), \"execute\": block.isExecute()}\n"
        "                })\n"
        "\n"
        "    def collect_imports_and_calls(self):\n"
        "        listing = currentProgram.getListing()\n"
        "        ext_funcs = currentProgram.getExternalFunctions()\n"
        "        imported_funcs = {}\n"
        "        for ext in ext_funcs:\n"
        "            name = ext.getName()\n"
        "            if name: imported_funcs[name] = \"0x%x\" % ext.getEntryPoint().getOffset()\n"
        "        self.results[\"imports\"] = [{\"name\": n, \"address\": a} for n, a in sorted(imported_funcs.items())]\n"
        "        call_sites = []\n"
        "        ref_mgr = currentProgram.getReferenceManager()\n"
        "        for func_name in CRITICAL_FUNCTIONS:\n"
        "            if func_name not in imported_funcs: continue\n"
        "            target_addr = currentProgram.getAddressFactory().getAddress(imported_funcs[func_name])\n"
        "            refs = ref_mgr.getReferencesTo(target_addr)\n"
        "            for ref in refs:\n"
        "                if ref.getReferenceType().isCall():\n"
        "                    from_addr = ref.getFromAddress()\n"
        "                    func = listing.getFunctionContaining(from_addr)\n"
        "                    caller_name = func.getName() if func else \"unknown\"\n"
        "                    call_sites.append({\n"
        "                        \"target_function\": func_name,\n"
        "                        \"call_address\": \"0x%x\" % from_addr.getOffset(),\n"
        "                        \"caller_function\": caller_name\n"
        "                    })\n"
        "        self.results[\"call_sites\"] = call_sites\n"
        "\n"
        "    def collect_strings(self):\n"
        "        listing = currentProgram.getListing()\n"
        "        string_iter = listing.getDefinedData(True)\n"
        "        seen = set()\n"
        "        for data in string_iter:\n"
        "            if data.getDataType().getName().lower().startswith(\"string\"):\n"
        "                val = data.getValue()\n"
        "                if val is None: continue\n"
        "                s = str(val)\n"
        "                for pattern in SUSPICIOUS_STRING_PATTERNS:\n"
        "                    if pattern in s:\n"
        "                        addr = data.getAddress()\n"
        "                        key = (\"0x%x\" % addr.getOffset(), s[:200])\n"
        "                        if key not in seen:\n"
        "                            seen.add(key)\n"
        "                            self.results[\"suspicious_strings\"].append({\n"
        "                                \"address\": \"0x%x\" % addr.getOffset(),\n"
        "                                \"value\": s[:500]\n"
        "                            })\n"
        "                        break\n"
        "\n"
        "    def write_reports(self):\n"
        "        with open(\"triage_report.json\", \"w\") as f:\n"
        "            json.dump(self.results, f, indent=2)\n";

    FILE *sf = fopen(script_path, "w");
    if (!sf) { free(ghidra_install); return AIO_ERR_BACKEND; }
    fputs(triage_py, sf);
    fclose(sf);

    int ret = run_ghidra_headless(ghidra_install, config->binary_path,
                                   project_dir, project_name, script_path,
                                   config->timeout_sec > 0 ? config->timeout_sec : 300);

    char json_path[256];
    snprintf(json_path, sizeof(json_path), "%s/triage_report.json", project_dir);

    *result = parse_json_report(json_path);

    if (config->delete_project) {
        char cmd[256];
        snprintf(cmd, sizeof(cmd), "rm -rf %s", project_dir);
        system(cmd);
    }

    free(ghidra_install);

    if (ret != 0 || !*result) return AIO_ERR_EXEC;
    return AIO_OK;
}

aio_error_t aio_triage_run_to_files(const aio_triage_config_t *config,
                                     const char *json_path, const char *md_path) {
    aio_triage_result_t *result = NULL;
    aio_error_t err = aio_triage_run(config, &result);
    if (err != AIO_OK) return err;

    char project_dir[256], project_name[128];
    snprintf(project_dir, sizeof(project_dir), "/tmp/aio_triage_%d", getpid());
    snprintf(project_name, sizeof(project_name), "aio_triage_%s", basename(config->binary_path));

    if (json_path) {
        char src_json[256];
        snprintf(src_json, sizeof(src_json), "%s/triage_report.json", project_dir);
        if (access(src_json, F_OK) == 0) {
            FILE *src = fopen(src_json, "r");
            FILE *dst = fopen(json_path, "w");
            if (src && dst) {
                char buf[4096];
                size_t n;
                while ((n = fread(buf, 1, sizeof(buf), src)) > 0) {
                    fwrite(buf, 1, n, dst);
                }
            }
            if (src) fclose(src);
            if (dst) fclose(dst);
        }
    }

    if (md_path && result) {
        FILE *f = fopen(md_path, "w");
        if (f) {
            fprintf(f, "# Ghidra Triage Report\n\n");
            fprintf(f, "## Binary: %s\n\n", config->binary_path);
            if (result->metadata.architecture) {
                fprintf(f, "## Metadata\n");
                fprintf(f, "- Architecture: %s\n", result->metadata.architecture);
                fprintf(f, "- Endianness: %s\n", result->metadata.endianness);
                fprintf(f, "- Entry Point: %s\n\n", result->metadata.entry_point);
            }
            if (result->segments_count > 0) {
                fprintf(f, "## Segments (%zu)\n\n", result->segments_count);
                for (size_t i = 0; i < result->segments_count; i++) {
                    fprintf(f, "- %s: 0x%lx-0x%lx (%zu bytes) [R:%d W:%d X:%d]\n",
                            result->segments[i].name, result->segments[i].start,
                            result->segments[i].end, result->segments[i].size,
                            result->segments[i].read, result->segments[i].write,
                            result->segments[i].execute);
                }
                fprintf(f, "\n");
            }
            if (result->imports_count > 0) {
                fprintf(f, "## Imports (%zu)\n\n", result->imports_count);
                for (size_t i = 0; i < result->imports_count; i++) {
                    fprintf(f, "- %s @ 0x%lx\n", result->imports[i].name, result->imports[i].address);
                }
                fprintf(f, "\n");
            }
            if (result->call_sites_count > 0) {
                fprintf(f, "## Critical Function Call Sites (%zu)\n\n", result->call_sites_count);
                for (size_t i = 0; i < result->call_sites_count; i++) {
                    fprintf(f, "- %s called from %s @ 0x%lx\n",
                            result->call_sites[i].target_function,
                            result->call_sites[i].caller_function,
                            result->call_sites[i].call_address);
                }
                fprintf(f, "\n");
            }
            if (result->suspicious_strings_count > 0) {
                fprintf(f, "## Suspicious Strings (%zu)\n\n", result->suspicious_strings_count);
                for (size_t i = 0; i < result->suspicious_strings_count; i++) {
                    fprintf(f, "- 0x%lx: %s\n",
                            result->suspicious_strings[i].address,
                            result->suspicious_strings[i].value);
                }
            }
            fclose(f);
        }
    }

    aio_triage_result_free(result);
    return AIO_OK;
}

void aio_triage_result_free(aio_triage_result_t *result) {
    if (!result) return;
    free(result->metadata.architecture);
    free(result->metadata.endianness);
    free(result->metadata.entry_point);
    for (size_t i = 0; i < result->segments_count; i++) free(result->segments[i].name);
    free(result->segments);
    for (size_t i = 0; i < result->imports_count; i++) free(result->imports[i].name);
    free(result->imports);
    for (size_t i = 0; i < result->call_sites_count; i++) {
        free(result->call_sites[i].target_function);
        free(result->call_sites[i].caller_function);
    }
    free(result->call_sites);
    for (size_t i = 0; i < result->suspicious_strings_count; i++) {
        free(result->suspicious_strings[i].value);
    }
    free(result->suspicious_strings);
    free(result);
}
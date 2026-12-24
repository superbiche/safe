package misegate

import (
	"encoding/json"
	"strings"
)

// A task can declare tools of its own, which mise installs before it runs
// the task and which `mise ls` does not list. `mise tasks ls` does.

// task is what one task says about installs.
type task struct {
	names   []string
	refs    []string // the tasks it starts, "" for one safe cannot name
	targets []target
	sources []string // the configuration files of its project
}

// loadTasks reads every task mise knows, hidden ones and those of the other
// projects of a monorepo included.
func (r *run) loadTasks() ([]task, error) {
	if r.tasksRead {
		return r.tasks, nil
	}
	out, err := r.mise("tasks", "ls", "--json", "--hidden", "--all")
	if err != nil {
		// A mise without monorepos does not know --all.
		if out, err = r.mise("tasks", "ls", "--json", "--hidden"); err != nil {
			return nil, err
		}
	}
	tasks, err := parseTasks(out)
	if err != nil {
		return nil, err
	}
	r.tasks, r.tasksRead = tasks, true
	return tasks, nil
}

func parseTasks(raw []byte) ([]task, error) {
	var entries []json.RawMessage
	if kind(raw) != '[' || json.Unmarshal(raw, &entries) != nil {
		return nil, errSchema
	}
	var tasks []task
	for _, entry := range entries {
		members, err := object(entry)
		if err != nil {
			return nil, err
		}
		var t task
		for _, m := range members {
			switch m.key {
			case "name":
				var name string
				if kind(m.value) != '"' || json.Unmarshal(m.value, &name) != nil {
					return nil, errSchema
				}
				t.names = append(t.names, name)
			case "aliases":
				var aliases []string
				if json.Unmarshal(m.value, &aliases) != nil {
					return nil, errSchema
				}
				t.names = append(t.names, aliases...)
			case "config_sources":
				if json.Unmarshal(m.value, &t.sources) != nil {
					return nil, errSchema
				}
			case "depends", "depends_post":
				if t.refs, err = addRefs(t.refs, m.value, false); err != nil {
					return nil, err
				}
			case "run":
				if t.refs, err = addRefs(t.refs, m.value, true); err != nil {
					return nil, err
				}
			case "tools":
				if t.targets, err = taskTargets(m.value); err != nil {
					return nil, err
				}
			}
		}
		if len(t.names) == 0 {
			return nil, errSchema
		}
		tasks = append(tasks, t)
	}
	return tasks, nil
}

// addRefs reads a list of task references: "name args", ["name", "arg"], or
// {"task": ...} and {"tasks": [...]}. In a run list a string is a script.
func addRefs(refs []string, value json.RawMessage, script bool) ([]string, error) {
	if empty(value) {
		return refs, nil
	}
	var entries []json.RawMessage
	if kind(value) != '[' || json.Unmarshal(value, &entries) != nil {
		return nil, errSchema
	}
	for _, entry := range entries {
		switch kind(entry) {
		case '"':
			if !script {
				refs = append(refs, reference(entry))
			}
		case '[':
			var words []json.RawMessage
			if json.Unmarshal(entry, &words) != nil || len(words) == 0 {
				return nil, errSchema
			}
			refs = append(refs, reference(words[0]))
		case '{':
			members, err := object(entry)
			if err != nil {
				return nil, err
			}
			for _, m := range members {
				switch m.key {
				case "task":
					refs = append(refs, reference(m.value))
				case "tasks":
					if refs, err = addRefs(refs, m.value, false); err != nil {
						return nil, err
					}
				}
			}
		default:
			return nil, errSchema
		}
	}
	return refs, nil
}

// reference is the task a reference names, "" when only mise can tell.
func reference(value json.RawMessage) string {
	var s string
	if kind(value) != '"' || json.Unmarshal(value, &s) != nil {
		return ""
	}
	words := strings.Fields(s)
	if len(words) == 0 {
		return ""
	}
	return words[0]
}

// taskTargets reads {"npm:x": "1.0.0", "npm:y": {"version": "1", ...}}.
func taskTargets(value json.RawMessage) ([]target, error) {
	if empty(value) {
		return nil, nil
	}
	if kind(value) != '{' {
		return nil, errSchema
	}
	tools, err := object(value)
	if err != nil {
		return nil, err
	}
	var targets []target
	for _, tool := range tools {
		version, options := "", []string(nil)
		switch kind(tool.value) {
		case '"':
			if json.Unmarshal(tool.value, &version) != nil {
				return nil, errSchema
			}
		case '{':
			members, err := object(tool.value)
			if err != nil {
				return nil, err
			}
			for _, m := range members {
				if m.key != "version" {
					if !empty(m.value) {
						options = append(options, m.key)
					}
				} else if kind(m.value) != '"' || json.Unmarshal(m.value, &version) != nil {
					return nil, errSchema
				}
			}
		default:
			return nil, errSchema
		}
		spec := tool.key
		if version != "" {
			spec += "@" + version
		}
		targets = append(targets, target{spec: spec, options: strings.Join(options, ",")})
	}
	return targets, nil
}

// reached are the named tasks and every task they start. A name that is not in
// the list (a pattern, a template) could be any task, so all of them count.
//
// A monorepo lists //project:name. Inside a project, name and :name are its
// own task: safe takes that of every project.
func reached(tasks []task, names []string) []int {
	index := map[string][]int{}
	for i, t := range tasks {
		for _, name := range t.names {
			index[name] = append(index[name], i)
			if _, own, ok := strings.Cut(name, ":"); ok && strings.HasPrefix(name, "//") {
				index[own] = append(index[own], i)
				index[":"+own] = append(index[":"+own], i)
			}
		}
	}
	seen := make([]bool, len(tasks))
	for queue := names; len(queue) > 0; queue = queue[1:] {
		found := index[queue[0]]
		if len(found) == 0 {
			for i := range seen {
				seen[i] = true
			}
			break
		}
		for _, i := range found {
			if !seen[i] {
				seen[i] = true
				queue = append(queue, tasks[i].refs...)
			}
		}
	}
	var out []int
	for i := range tasks {
		if seen[i] {
			out = append(out, i)
		}
	}
	return out
}

// toolsOf are the tools of some tasks, each once.
func toolsOf(tasks []task, some []int) []target {
	var targets []target
	listed := map[target]bool{}
	for _, i := range some {
		for _, tool := range tasks[i].targets {
			if !listed[tool] {
				listed[tool] = true
				targets = append(targets, tool)
			}
		}
	}
	return targets
}

// taskNames are the tasks of a run: the first word, and each word after a
// ":::". Without any, mise runs the task named default.
func taskNames(words []string) []string {
	names := []string{"default"}
	if len(words) > 0 {
		names[0] = words[0]
	}
	for i, word := range words {
		if word == ":::" && i+1 < len(words) {
			names = append(names, words[i+1])
		}
	}
	return names
}

// gateTask gates a run of tasks: mise first installs the missing configured
// tools, the tools of the tasks and those named with --tool, unless a
// setting turns that off.
func (r *run) gateTask(words, tools []string) int {
	r.taskNames = taskNames(words)
	if !r.autoInstall("auto_install") {
		return r.audit(nil)
	}
	var targets []target
	for _, tool := range tools {
		targets = append(targets, target{spec: tool})
	}
	if !r.autoInstall("task.run_auto_install") {
		return r.audit(targets)
	}
	tasks, err := r.loadTasks()
	if err != nil {
		return r.unreadTasks()
	}
	for _, t := range toolsOf(tasks, reached(tasks, r.taskNames)) {
		if !r.isInstalled(t.spec) {
			targets = append(targets, t)
		}
	}
	return r.preflight(0, "a task run", targets...)
}

// isInstalled asks mise whether a version that serves the spec is there.
func (r *run) isInstalled(spec string) bool {
	_, err := r.mise("where", spec)
	return err == nil
}

func (r *run) unreadTasks() int {
	return r.infra("cannot read the tools of the tasks (mise tasks ls failed or returned malformed output) — a task run would install unaudited")
}

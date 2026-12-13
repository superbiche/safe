// Package discovery inventories a local project tree. It only inspects
// filenames, .safe-audit configuration and repository markers.
package discovery

import "strings"

func names(s string) map[string]bool {
	set := map[string]bool{}
	for _, name := range strings.Fields(s) {
		set[name] = true
	}
	return set
}

// Do not classify repositories in installed trees as nested clones. A full
// inventory still needs to see dependencies installed from source.
var derived = names(`.git .hg .svn node_modules vendor .venv venv env .tox .nox
 __pycache__ .pytest_cache .mypy_cache .ruff_cache .cache .parcel-cache .turbo
 .next .nuxt .vite dist build out coverage target`)

var locks = names(`package-lock.json npm-shrinkwrap.json pnpm-lock.yaml yarn.lock
 bun.lock bun.lockb uv.lock poetry.lock Pipfile.lock composer.lock Cargo.lock
 go.sum pom.xml gradle.lockfile`)

var manifests = names(`.safe-audit package.json pyproject.toml composer.json
 Cargo.toml go.mod build.gradle build.gradle.kts`)

func manifest(name string) bool {
	return locks[name] || manifests[name] ||
		strings.HasPrefix(name, "requirements") && strings.HasSuffix(name, ".txt")
}

var sourceNames = names(`Dockerfile Containerfile Makefile GNUmakefile Gemfile Rakefile
 Procfile Brewfile Justfile Taskfile.yml Taskfile.yaml Jenkinsfile Vagrantfile .envrc
 .npmrc .yarnrc .yarnrc.yml .pypirc .gitignore .dockerignore .editorconfig`)

var sourceExtensions = names(`sh bash zsh fish ps1 psm1 bat cmd js mjs cjs jsx ts tsx mts cts
 py pyw rb php go rs java kt kts scala c cc cpp cxx h hh hpp cs swift m mm lua pl pm
 r R dart ex exs erl hrl clj cljs fs fsx sql graphql gql html htm css scss sass less
 json jsonc json5 yaml yml toml ini cfg conf properties xml lock md mdx rst txt`)

func sourceFile(name string) bool {
	return sourceNames[name] || sourceExtensions[name[strings.LastIndexByte(name, '.')+1:]]
}

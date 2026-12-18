# Targets for this fork's CI runner (upstream quic-go has none). Recipes
# run under /bin/sh (dash on the Linux CI machines): POSIX sh only.
.PHONY: test-race test-race-shard ci-impact
GO_TEST_RACE = GOWORK=off go test -race -timeout 60m
# test-race: every package's tests, integration tests included, with the
# race detector.
test-race:
	$(GO_TEST_RACE) ./...

# test-race-shard SHARD=<i>/<n>: shard i (0..n-1) of test-race; the n
# shards, each its own CI job at once, run every test once between them.
# The packages in SHARD_BY_NAME (the integration tests, ~20 min alone, and
# the root package) split by test name: every n-th name `go test -list`
# prints, sorted, from the i-th, so a new test lands in a shard by itself;
# every other package runs whole in the shard of its place in `go list`.
SHARD_BY_NAME = github.com/nfltr/quic-go/integrationtests/self github.com/nfltr/quic-go
test-race-shard:
	@s='$(SHARD)'; i=$${s%%/*}; n=$${s#*/}; \
	case "$$i" in ''|*[!0-9]*) i=x ;; esac; case "$$n" in ''|*[!0-9]*) n=0 ;; esac; \
	if [ "$$i" = x ] || [ "$$n" -lt 1 ] || [ "$$i" -ge "$$n" ]; then \
		echo "test-race-shard: SHARD=<i>/<n> with 0 <= i < n is required (got '$$s'), e.g. make test-race-shard SHARD=0/8" >&2; exit 2; fi; \
	all=$$(GOWORK=off go list ./...) || exit 1; rc=0; \
	pkgs=$$(printf '%s\n' "$$all" | grep -vxF "$$(printf '%s\n' $(SHARD_BY_NAME))" | awk -v i="$$i" -v n="$$n" '(NR - 1) % n == i'); \
	for p in $(SHARD_BY_NAME); do \
		list=$$($(GO_TEST_RACE) -list '.*' "$$p") || { printf '%s\n' "$$list"; echo "test-race-shard: go test -list $$p failed (above): fix the build, then run again" >&2; exit 1; }; \
		names=$$(printf '%s\n' "$$list" | grep -E '^(Test|Example|Fuzz)' | LC_ALL=C sort | awk -v i="$$i" -v n="$$n" '(NR - 1) % n == i' | paste -sd '|' -); \
		echo "test-race-shard: $$p shard $$i/$$n: $$(printf '%s' "$$names" | awk -F'|' '{ print NF }' | sed 's/^$$/0/') of $$(printf '%s\n' "$$list" | grep -cE '^(Test|Example|Fuzz)') tests"; \
		[ -z "$$names" ] || $(GO_TEST_RACE) -run "^($$names)\$$" "$$p" || rc=1; \
	done; \
	echo "test-race-shard: shard $$i/$$n: $$(printf '%s' "$$pkgs" | grep -c .) other packages whole"; \
	[ -z "$$pkgs" ] || $(GO_TEST_RACE) $$pkgs || rc=1; \
	exit $$rc

# ci-impact BASE=<commit>: test-race of the packages changed since BASE (the
# working tree against it, untracked files too: a file counts for the
# package of its directory or the nearest one above) and of every package
# whose tests link one of them; go.mod, go.sum or this Makefile changed:
# every package. Nothing changed: nothing to test.
ci-impact:
	@[ -n '$(BASE)' ] || { echo "ci-impact: BASE=<commit> is required, e.g. make ci-impact BASE=origin/nfltr" >&2; exit 2; }
	@git rev-parse -q --verify '$(BASE)^{commit}' >/dev/null || { echo "ci-impact: BASE=$(BASE) is no commit here: git fetch origin <its branch> first, or name another BASE" >&2; exit 2; }
	@changed=$$(git diff --name-only '$(BASE)' -- && git ls-files --others --exclude-standard) || exit 1; \
	if printf '%s\n' "$$changed" | grep -qxE 'go\.(mod|sum)|Makefile'; then \
		echo "ci-impact: go.mod, go.sum or the Makefile changed since $(BASE): every package"; $(GO_TEST_RACE) ./...; exit; fi; \
	mod=$$(GOWORK=off go list -m) && dirs=$$(GOWORK=off go list -f '{{.Dir}}' ./...) && top=$$(pwd -P) || exit 1; \
	hit=$$(printf '%s\n' "$$changed" | awk -v mod="$$mod" -v top="$$top" -v dirs="$$dirs" ' \
		BEGIN { n = split(dirs, d, "\n"); for (k = 1; k <= n; k++) { r = substr(d[k], length(top) + 2); pkg[r] = r == "" ? mod : mod "/" r } } \
		NF { f = $$0; while (1) { if (index(f, "/") == 0) { f = ""; } else { sub(/\/[^\/]*$$/, "", f) } if (f in pkg) { print pkg[f]; break } if (f == "") break } }' | sort -u); \
	[ -n "$$hit" ] || { echo "ci-impact: no package changed since $(BASE): nothing to test"; exit 0; }; \
	pkgs=$$(GOWORK=off go list -test -f '{{.ImportPath}}{{range .Deps}} {{.}}{{end}}' ./... | awk -v hit="$$hit" ' \
		BEGIN { n = split(hit, h, "\n"); for (k = 1; k <= n; k++) want[h[k]] = 1 } \
		$$1 ~ /\.test$$/ { for (k = 2; k <= NF; k++) if ($$k in want) { p = $$1; sub(/\.test$$/, "", p); print p; break } }' | sort -u); \
	echo "ci-impact: changed since $(BASE): $$(echo $$hit); tested: $$(echo $$pkgs | wc -w | tr -d ' ') packages"; \
	[ -z "$$pkgs" ] || $(GO_TEST_RACE) $$pkgs

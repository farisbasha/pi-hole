#!/usr/bin/env bats
# Tests for the output of list.sh (pihole allow/deny) and query.sh (pihole -q)

load 'libs/bats-support/load'
load 'libs/bats-assert/load'
load 'libs/bats-file/load'
load 'bats_helper.bash'

setup_file() {
    # Install the required dependencies (list.sh needs jq)
    run bash -c "
        source /opt/pihole/basic-install.sh
        package_manager_detect
        update_package_cache
        build_dependency_package
        install_dependent_packages
    "
    assert_success
}

# list.sh talks to the API and parses its answer with jq. The functions are
# extracted and run against a stubbed API so that only the formatting of their
# output is tested.
list_fn() {
    local fn="${1}"
    sed -n "/^${fn}() {\$/,/^}\$/p" /opt/pihole/list.sh > "${BATS_TEST_TMPDIR}/list-function.sh"
    run bash -c "
        COL_BLUE='<B>'; COL_NC='</N>'; TICK='[ok]'; CROSS='[x]'; INFO='[i]'
        verbose=true; typeId=allow; kindId=exact
        LoginAPI() { :; }
        LogoutAPI() { :; }
        GetFTLData() { cat '${BATS_TEST_TMPDIR}/answer.json'; }
        PostFTLData() { cat '${BATS_TEST_TMPDIR}/answer.json'; }
        domList=(example.com)
        source '${BATS_TEST_TMPDIR}/list-function.sh'
        ${fn}
    "
}

@test "list.sh lists domains with their comment, groups and dates" {
    jq --null-input --compact-output '{domains: [
        {domain: "a.example.com", comment: "plain", groups: [0, 2], date_added: 1700000000, date_modified: 1700000100},
        {domain: "b.example.com", comment: null, groups: [0], date_added: 1, date_modified: 2},
        {domain: "(\\.|^)c\\.example\\.com$", comment: "", groups: [], date_added: 3, date_modified: 4}
    ]}' > "${BATS_TEST_TMPDIR}/answer.json"

    list_fn Displaylist
    assert_success
    assert_line --index 0 "  [ok] Found 3 domain(s) in the exact allowlist:"
    assert_line "    - <B>\"a.example.com\"</N>"
    assert_line "      Comment: \"plain\""
    assert_line "      Groups: [0,2]"
    assert_line "      Added: $(date -d @1700000000)"
    assert_line "      Last modified: $(date -d @1700000100)"
    assert_line "      Comment: null"
    # echo -e turns the JSON-escaped "\\" into a single backslash
    assert_line "    - <B>\"(\\.|^)c\\.example\\.com\$\"</N>"
    assert_line "      Comment: \"\""
    assert_line "      Groups: []"
    assert_equal "${#lines[@]}" 16
}

@test "list.sh keeps comments with quotes, backslashes, tabs and accents on one entry" {
    jq --null-input --compact-output '{domains: [
        {domain: "a.example.com", comment: "say \"hi\" \\ back\ttab é", groups: [0], date_added: 1, date_modified: 2},
        {domain: "b.example.com", comment: "second", groups: [0], date_added: 1, date_modified: 2}
    ]}' > "${BATS_TEST_TMPDIR}/answer.json"

    list_fn Displaylist
    assert_success
    assert_line "    - <B>\"a.example.com\"</N>"
    assert_line "    - <B>\"b.example.com\"</N>"
    assert_line "      Comment: \"second\""
    assert_equal "${#lines[@]}" 11
}

@test "list.sh reports an empty list" {
    echo '{"domains": []}' > "${BATS_TEST_TMPDIR}/answer.json"

    list_fn Displaylist
    assert_success
    assert_output "  [i] No domains found in the exact allowlist"
}

@test "list.sh lists every domain it added" {
    echo '{"processed": {"success": [{"item": "a.example.com"}, {"item": "b.example.com"}], "errors": []}}' > "${BATS_TEST_TMPDIR}/answer.json"

    list_fn AddDomain
    assert_success
    assert_line --index 0 "  [ok] Added 2 domain(s):"
    assert_line --index 1 "    - <B>a.example.com</N>"
    assert_line --index 2 "    - <B>b.example.com</N>"
}

# query.sh (pihole -q) formats the answer of the API's search endpoint the same
# way. It runs under sh, so the extracted function does too.
query_fn() {
    sed -n '/^GenerateOutput() {$/,/^}$/p' /opt/pihole/query.sh > "${BATS_TEST_TMPDIR}/query-function.sh"
    run sh -c "
        COL_BLUE='<B>'; COL_GREEN='<G>'; COL_RED='<R>'; COL_NC='</N>'
        partial=false; domain=ads.example.com
        . '${BATS_TEST_TMPDIR}/query-function.sh'
        GenerateOutput \"\$(cat '${BATS_TEST_TMPDIR}/answer.json')\"
    "
}

@test "pihole -q shows whether a matching domain list entry is exact or regex" {
    jq --null-input --compact-output '{search: {
        domains: [
            {domain: "ads.example.com", type: "deny", kind: "exact"},
            {domain: "(\\.|^)example\\.com$", type: "allow", kind: "regex"},
            {domain: "^ads[0-9]{1,3}\\.example\\.com$", type: "deny", kind: "regex"}
        ],
        gravity: []
    }}' > "${BATS_TEST_TMPDIR}/answer.json"

    query_fn
    assert_success
    assert_line --index 0 "Found 3 domains exactly matching '<B>ads.example.com</N>'."
    assert_line "  - <G>ads.example.com</N> (type: exact deny domain)"
    assert_line "  - <G>(\\.|^)example\\.com\$</N> (type: regex allow domain)"
    # a comma inside the regex must not split the entry
    assert_line "  - <G>^ads[0-9]{1,3}\\.example\\.com\$</N> (type: regex deny domain)"
    assert_line "Found 0 lists exactly matching '<B>ads.example.com</N>'."
    assert_equal "${#lines[@]}" 5
}

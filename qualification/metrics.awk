# SPDX-License-Identifier: LGPL-3.0-only
# Read one repository-relative path per line. Structural trends for formatted
# Rust only: ignore line comments and ordinary strings when counting braces.
function rank(k, fraction,    i,n) {
    for (i=1; i<=longest[k]; ++i) {
        n += lengths[k,i]
        if (n >= functions[k]*fraction) return i
    }
    return 0
}
function rust(s,    i,n,block,token) {
    if (kind == "library") {
        if (s ~ /^pub (const )?fn /) api++
        if (s ~ /^pub (enum|type|trait|struct) /) types++
    }
    # Count overlapping repeats of five lines containing words or numbers.
    if (s ~ /[[:alnum:]]/) {
        block = s
        for (i=1; i<5; ++i) block = last[(used-i)%4] SUBSEP block
        if (used >= 4 && seen[kind,block]++) duplicates[kind]++
        last[used++ % 4] = s
    }
    gsub(/"([^"\\]|\\.)*"/, "", s)
    sub(/\/\/.*/, "", s)
    if (!start && s ~ /^(pub(\([^)]*\))? )?(unsafe )?(const )?fn /) {
        start = line
        depth = opened = controls = 0
    }
    if (!start) return
    controls += gsub(/(^|[^[:alnum:]_])(if|for|while|loop|match)[^[:alnum:]_]/, " ", s)
    while (match(s, /[{}]/)) {
        token = substr(s,RSTART,1)
        s = substr(s,RSTART+1)
        opened = 1
        depth += token == "{" ? 1 : -1
        if (depth - 1 > nested[kind]) nested[kind] = depth - 1
    }
    if (opened && depth == 0) {
        n = line - start + 1
        functions[kind]++
        lengths[kind,n]++
        if (n > 50) large[kind]++
        if (n > 100) huge[kind]++
        if (controls > peak[kind]) peak[kind] = controls
        if (n > longest[kind]) {
            longest[kind] = n
            location[kind] = file ":" start
        }
        start = 0
    }
}
{
    sub(/^\.\//, "")
    file = $0
    if (file == "LICENSE.md") next
    if (file ~ /\.md$/) kind = "markdown"
    else if (file == "qualify" || file ~ /(^qualification\/|\/qualification\/).*\.(sh|rs|html|awk)$/ || file == "crates/bfv/tests/portable.rs") kind = "harness"
    else if (file ~ /^crates\/.*\.rs$/) kind = file ~ /\/tests[.\/]/ ? "tests" : "library"
    else next
    files[kind]++
    line = words = used = 0
    while ((status = getline < file) > 0) {
        line++
        if (kind == "markdown") {
            words += NF
            if ((/\/crates\/.*\.rs#L[0-9]/ && !/https:/) || /plico\/blob\/main\/crates\/.*\.rs#L[0-9]/) anchors++
            continue
        }
        sub(/^[[:space:]]+/, "")
        if (/^($|\/\/)/ || (file !~ /\.rs$/ && /^#[ !]/)) continue
        code[kind]++
        if (file ~ /\.rs$/) rust($0)
    }
    close(file)
    if (start || status < 0) {print "Cannot measure",file,start; exit 1}
    lines[kind] += line
    if (kind == "harness" && file ~ /\.rs$/) drivers += line
    if (kind == "markdown") {
        total += words
        printf "%5d lines %5d words  %s\n", line,words,file
    }
}
END {
    printf "%5d lines %5d words  total (%d local line references)\n", lines["markdown"],total,anchors
    printf "Public functions %d, types %d\n", api,types
    printf "Harness: %d Rust lines, %d other source lines\n", drivers,lines["harness"]-drivers
    print "group       files lines  code  fns  p50  p95  max  >50 >100 depth controls repeats  longest"
    split("library tests harness", groups, " ")
    for (g=1; g<=3; ++g) {
        k = groups[g]
        printf "%-11s %5d %5d %5d %4d %4d %4d %4d %4d %4d %5d %8d %7d  %s\n", k,files[k],lines[k],code[k],functions[k],rank(k,0.5),rank(k,0.95),longest[k],large[k],huge[k],nested[k],peak[k],duplicates[k],location[k]
    }
}

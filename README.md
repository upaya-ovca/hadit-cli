# hadit-cli

Point it at a list of URLs and it reports how the security headers look.

    go run . urls.txt --min-score 6 --csv report.csv

`urls.txt` holds one URL per line; blank lines and `#` comments are skipped.
Exit code 0 means every URL met the threshold, 1 means at least one did not.

Build and test:

    git clone https://github.com/upaya-ovca/hadit-cli
    cd hadit-cli && go build -o hadit .
    go test ./...

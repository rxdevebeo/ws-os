package main

import (
	"fmt"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
)

// /data is the volume: it survives restarts and releases. SQLite without cgo
// (modernc.org/sqlite) keeps its file there too, for example /data/app.db.
const file = "/data/visits"

var lock sync.Mutex

func visit() (int, error) {
	lock.Lock()
	defer lock.Unlock()
	text, err := os.ReadFile(file)
	if err != nil && !os.IsNotExist(err) {
		return 0, err
	}
	n, _ := strconv.Atoi(strings.TrimSpace(string(text)))
	n++
	if err := os.WriteFile(file+".new", []byte(strconv.Itoa(n)), 0o600); err != nil {
		return 0, err
	}
	return n, os.Rename(file+".new", file)
}

func main() {
	http.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) { fmt.Fprintln(w, "ok") })
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		n, err := visit()
		if err != nil {
			log.Print(err)
			http.Error(w, "the volume does not answer", http.StatusInternalServerError)
			return
		}
		fmt.Fprintf(w, "It works. Visits: %d\n", n)
	})
	port := os.Getenv("PORT")
	if port == "" {
		port = "3000"
	}
	log.Fatal(http.ListenAndServe("127.0.0.1:"+port, nil))
}

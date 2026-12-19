.PHONY: build serve clean

# No PGO: the profile grows the gzipped WASM by 5.6% (see website/scripts/build-wasm.sh).
build:
	GOOS=js GOARCH=wasm go build -pgo=off -o playground/gosqlx.wasm ../wasm/

serve: build
	@echo "Serving at http://localhost:8080"
	cd playground && python3 -m http.server 8080

clean:
	rm -f playground/gosqlx.wasm

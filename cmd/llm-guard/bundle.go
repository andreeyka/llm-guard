package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/andreeyka/llm-guard/console/rulebundle"
	"github.com/andreeyka/llm-guard/console/rulesmgr"
	"github.com/andreeyka/llm-guard/engine/catalog"
)

func buildBundle(args []string, stderr io.Writer) int {
	flags := flag.NewFlagSet("rules bundle", flag.ContinueOnError)
	flags.SetOutput(stderr)
	name := flags.String("name", "", "имя набора")
	version := flags.String("version", "", "версия набора")
	desc := flags.String("description", "", "описание набора")
	out := flags.String("o", "", "выходной YAML-файл")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if flags.NArg() == 0 || *out == "" || *name == "" || *version == "" {
		fmt.Fprint(stderr, rulesUsage)
		return 2
	}
	b := rulebundle.Bundle{Format: 1, Name: *name, Version: *version, Description: *desc}
	remaining := int64(rulebundle.MaxBytes)
	for _, f := range flags.Args() {
		data, err := rulebundle.ReadFile(f, remaining)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		remaining -= int64(len(data))
		b.Files = append(b.Files, rulebundle.File{Name: filepath.Base(f), Content: string(data)})
	}
	data, err := b.Encode()
	if err == nil {
		err = writeRulesOutput(*out, data)
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

func generateBundleKey(args []string, stderr io.Writer) int {
	flags := flag.NewFlagSet("rules keygen", flag.ContinueOnError)
	flags.SetOutput(stderr)
	out := flags.String("o", "", "имя файла закрытого ключа (открытый ключ в .pub)")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if *out == "" || flags.NArg() != 0 {
		fmt.Fprint(stderr, rulesUsage)
		return 2
	}
	private, public, err := rulebundle.GenerateKeys()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if err = writeNewKey(*out, private); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if err = writeNewKey(*out+".pub", public); err != nil {
		os.Remove(*out)
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

func writeNewKey(path, key string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, writeErr := fmt.Fprintln(f, key)
	if err = errors.Join(writeErr, f.Close()); err != nil {
		os.Remove(path)
	}
	return err
}

func signBundle(args []string, stderr io.Writer) int {
	flags := flag.NewFlagSet("rules sign", flag.ContinueOnError)
	flags.SetOutput(stderr)
	key := flags.String("key", "", "файл закрытого ключа")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if *key == "" || flags.NArg() != 1 {
		fmt.Fprint(stderr, rulesUsage)
		return 2
	}
	seedData, err := rulebundle.ReadFile(*key, 1024)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	data, err := rulebundle.ReadFile(flags.Arg(0), rulebundle.MaxBytes)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	sig, err := rulebundle.Sign(string(seedData), data)
	if err == nil {
		err = writeRulesOutput(flags.Arg(0)+".sig", sig)
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

func checkBundle(src rulebundle.Source, stdout, stderr io.Writer) int {
	if src.PublicKey != "" && !strings.HasPrefix(src.PublicKey, "ed25519:") {
		data, err := rulebundle.ReadFile(src.PublicKey, 1024)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		src.PublicKey = strings.TrimSpace(string(data))
	}
	a, err := rulebundle.Fetch(context.Background(), nil, src, "")
	if err == nil {
		layers := make([]catalog.LayerFile, 0, len(a.Bundle.Files))
		for _, f := range a.Bundle.Files {
			layers = append(layers, catalog.LayerFile{Name: f.Name, Data: []byte(f.Content)})
		}
		err = rulesmgr.CheckLayers(layers)
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintf(stdout, "ok: %s@%s (%d)\n", a.Bundle.Name, a.Bundle.Version, len(a.Bundle.Files))
	return 0
}

package nimolink

import (
	"bufio"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// exportedNames lists what this package exports, one line each:
//
//	const <Name> <value>
//	func <Name>
//	type <Name>
//	field <Type>.<Name> <json key>
//	method <Type>.<Name>   (interface methods too)
func exportedNames(t *testing.T) map[string]bool {
	t.Helper()
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, ".", func(fi os.FileInfo) bool { return !strings.HasSuffix(fi.Name(), "_test.go") }, 0)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, pkg := range pkgs {
		for _, f := range pkg.Files {
			for _, d := range f.Decls {
				switch d := d.(type) {
				case *ast.FuncDecl:
					if !d.Name.IsExported() {
						continue
					}
					if d.Recv == nil {
						out["func "+d.Name.Name] = true
						continue
					}
					recv := d.Recv.List[0].Type
					if star, ok := recv.(*ast.StarExpr); ok {
						recv = star.X
					}
					if id, ok := recv.(*ast.Ident); ok && id.IsExported() {
						out["method "+id.Name+"."+d.Name.Name] = true
					}
				case *ast.GenDecl:
					for _, s := range d.Specs {
						switch s := s.(type) {
						case *ast.ValueSpec:
							if d.Tok != token.CONST {
								continue
							}
							for i, n := range s.Names {
								if !n.IsExported() || i >= len(s.Values) {
									continue
								}
								lit, ok := s.Values[i].(*ast.BasicLit)
								if !ok {
									t.Fatalf("const %s: not a literal", n.Name)
								}
								v := lit.Value
								if lit.Kind == token.STRING {
									v, _ = strconv.Unquote(v)
								}
								out["const "+n.Name+" "+v] = true
							}
						case *ast.TypeSpec:
							if !s.Name.IsExported() {
								continue
							}
							out["type "+s.Name.Name] = true
							switch ty := s.Type.(type) {
							case *ast.StructType:
								for _, fl := range ty.Fields.List {
									key := ""
									if fl.Tag != nil {
										tag, _ := strconv.Unquote(fl.Tag.Value)
										key, _, _ = strings.Cut(reflect.StructTag(tag).Get("json"), ",")
									}
									for _, n := range fl.Names {
										if n.IsExported() {
											out["field "+s.Name.Name+"."+n.Name+" "+key] = true
										}
									}
								}
							case *ast.InterfaceType:
								for _, m := range ty.Methods.List {
									for _, n := range m.Names {
										out["method "+s.Name.Name+"."+n.Name] = true
									}
								}
							}
						}
					}
				}
			}
		}
	}
	return out
}

// Design §3.9: what was exported stays, with the same value; a new name
// fails here until it is added to the list, so that a pull request shows it.
func TestNamesOnlyGrow(t *testing.T) {
	f, err := os.Open("testdata/names.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	listed := map[string]bool{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		listed[line] = true
	}
	have := exportedNames(t)
	var missing, added []string
	for l := range listed {
		if !have[l] {
			missing = append(missing, l)
		}
	}
	for l := range have {
		if !listed[l] {
			added = append(added, l)
		}
	}
	sort.Strings(missing)
	sort.Strings(added)
	for _, l := range missing {
		t.Errorf("gone or changed (names only grow, design §3.9): %s", l)
	}
	for _, l := range added {
		t.Errorf("new name, add it to mobile/testdata/names.txt: %s", l)
	}
}

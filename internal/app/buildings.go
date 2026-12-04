package app

import (
	_ "embed"
	"fmt"
	"math"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/tobby888/csu_dk2/internal/pyjson"
)

//go:embed data/buildings.json
var seedBuildings []byte

// SeedPath is where tools/sync-buildings writes the seed in the source tree.
const SeedPath = "internal/app/data/buildings.json"

// Coord is (lon, lat).
type Coord struct{ Lon, Lat float64 }

var (
	defaultBase   = Coord{112.936833, 28.157238}
	probeBearings = []float64{0, 120, 240}
	labelHints    = []string{"租房", "申报", "地址"}
)

const (
	probeRadiusM     = 3000.0
	probeRadiusRatio = 0.05
	locateAttempts   = 3
	verifyMaxM       = 50.0
	maxNameLen       = 12
	earthR           = 6371000.0
)

var (
	degRad  = math.Pi / 180.0
	degLatM = earthR * degRad
)

func degLonM(lat float64) float64 { return degLatM * math.Cos(lat*degRad) }

// Shift mirrors buildings.shift.
func Shift(p Coord, east, north float64) Coord {
	return Coord{p.Lon + east/degLonM(p.Lat), p.Lat + north/degLatM}
}

// randFloat is swappable in tests (random.random).
var randFloat = rand.Float64

// Scatter mirrors buildings.scatter: uniform over the disc area.
func Scatter(p Coord, radiusM float64) Coord {
	if radiusM <= 0 {
		return p
	}
	distanceM := radiusM * math.Sqrt(randFloat())
	bearing := randFloat() * 2 * math.Pi
	return Shift(p, distanceM*math.Sin(bearing), distanceM*math.Cos(bearing))
}

// Distance mirrors buildings.distance (haversine metres).
func Distance(a, b Coord) float64 {
	lat1, lat2 := a.Lat*degRad, b.Lat*degRad
	h := math.Pow(math.Sin((lat2-lat1)/2), 2) + math.Cos(lat1)*math.Cos(lat2)*math.Pow(math.Sin((b.Lon-a.Lon)*degRad/2), 2)
	return 2 * earthR * math.Asin(math.Min(1, math.Sqrt(h)))
}

func learnedPath() string { return filepath.Join(Cfg.DataDir, "buildings.learned.json") }

func readJSONObject(data []byte) *pyjson.Object {
	v, err := pyjson.Decode(data)
	if err != nil {
		return pyjson.NewObject()
	}
	if o, ok := v.(*pyjson.Object); ok {
		return o
	}
	return pyjson.NewObject()
}

func pyFloat(v any) (float64, bool) {
	switch t := v.(type) {
	case pyjson.Number:
		return t.Float(), true
	case float64:
		return t, true
	case int:
		return float64(t), true
	case bool:
		if t {
			return 1, true
		}
		return 0, true
	case string:
		f, err := strconv.ParseFloat(pyStrip(t), 64)
		return f, err == nil
	}
	return 0, false
}

func coordOf(v any) (Coord, bool) {
	list, ok := v.([]any)
	if !ok || len(list) != 2 {
		return Coord{}, false
	}
	lon, ok1 := pyFloat(list[0])
	lat, ok2 := pyFloat(list[1])
	if !ok1 || !ok2 {
		return Coord{}, false
	}
	return Coord{lon, lat}, true
}

var (
	buildingsMu  sync.Mutex
	seedCache    *pyjson.Object
	learnedCache *pyjson.Object
	seedOverride []byte // tests
)

func seed() (*pyjson.Object, error) {
	buildingsMu.Lock()
	defer buildingsMu.Unlock()
	if seedCache != nil {
		return seedCache, nil
	}
	data := seedBuildings
	if seedOverride != nil {
		data = seedOverride
	}
	obj := readJSONObject(data)
	if !pyjson.Truthy(obj.Get("points")) {
		return nil, Upstream("楼栋种子文件缺失或损坏：app/data/buildings.json")
	}
	seedCache = obj
	return obj, nil
}

func learned() *pyjson.Object {
	buildingsMu.Lock()
	defer buildingsMu.Unlock()
	if learnedCache == nil {
		data, err := os.ReadFile(learnedPath())
		if err != nil {
			learnedCache = pyjson.NewObject()
		} else {
			learnedCache = readJSONObject(data)
		}
	}
	return learnedCache
}

// ReloadBuildings mirrors buildings.reload().
func ReloadBuildings() {
	buildingsMu.Lock()
	seedCache, learnedCache = nil, nil
	buildingsMu.Unlock()
}

// SeedPoints returns the seed point map (sync tool).
func SeedPoints() (*pyjson.Object, error) {
	s, err := seed()
	if err != nil {
		return nil, err
	}
	return pyjson.AsObject(s.Get("points")), nil
}

// LearnedPoints returns the learned cache (sync tool).
func LearnedPoints() *pyjson.Object { return learned() }

// CoordOf exposes coordOf (sync tool).
func CoordOf(v any) (Coord, bool) { return coordOf(v) }

// BuildingBase mirrors buildings.base().
func BuildingBase() Coord {
	s, err := seed()
	if err != nil {
		panic(err)
	}
	if c, ok := coordOf(s.Get("base")); ok {
		return c
	}
	return defaultBase
}

// ResolveBuilding mirrors buildings.resolve.
func ResolveBuilding(schoolName string) (Coord, bool) {
	name := pyStrip(schoolName)
	if name == "" {
		return Coord{}, false
	}
	if c, ok := coordOf(learned().Get(name)); ok {
		return c, true
	}
	s, err := seed()
	if err != nil {
		panic(err)
	}
	return coordOf(pyjson.AsObject(s.Get("points")).Get(name))
}

// Cacheable mirrors buildings.cacheable.
func Cacheable(schoolName string) bool {
	name := pyStrip(schoolName)
	if name == "" || pyjson.Len(name) > maxNameLen {
		return false
	}
	for _, hint := range labelHints {
		if strings.Contains(name, hint) {
			return false
		}
	}
	return true
}

func dumpIndented(points *pyjson.Object) string {
	keys := append([]string(nil), points.Keys...)
	sort.Strings(keys)
	if len(keys) == 0 {
		return "{}\n"
	}
	var b strings.Builder
	b.WriteString("{\n")
	for i, k := range keys {
		b.WriteString("  " + pyjson.Dumps(k, pyjson.Default, false) + ": ")
		if list, ok := points.Get(k).([]any); ok {
			b.WriteString("[\n")
			for j, item := range list {
				b.WriteString("    " + pyjson.Dumps(item, pyjson.Default, false))
				if j < len(list)-1 {
					b.WriteString(",")
				}
				b.WriteString("\n")
			}
			b.WriteString("  ]")
		} else {
			b.WriteString(pyjson.Dumps(points.Get(k), pyjson.Default, false))
		}
		if i < len(keys)-1 {
			b.WriteString(",")
		}
		b.WriteString("\n")
	}
	b.WriteString("}\n")
	return b.String()
}

// LearnBuilding mirrors buildings.learn (atomic file update).
func LearnBuilding(schoolName string, c Coord) {
	name := pyStrip(schoolName)
	if !Cacheable(name) {
		return
	}
	cache := learned()
	previous, hadPrevious := coordOf(cache.Get(name))
	buildingsMu.Lock()
	cache.Set(name, []any{c.Lon, c.Lat})
	text := dumpIndented(cache)
	buildingsMu.Unlock()
	path := learnedPath()
	_ = os.MkdirAll(filepath.Dir(path), 0o700)
	tmp := strings.TrimSuffix(path, filepath.Ext(path)) + ".tmp"
	if err := os.WriteFile(tmp, []byte(text), 0o600); err == nil {
		_ = os.Rename(tmp, path)
	}
	buildingsMu.Lock()
	learnedCache = nil
	buildingsMu.Unlock()
	if hadPrevious && Distance(previous, c) > 1000 {
		logWarning("building.relocated", "building", name,
			"previous", fmt.Sprintf("%.6f,%.6f", previous.Lon, previous.Lat),
			"current", fmt.Sprintf("%.6f,%.6f", c.Lon, c.Lat),
			"distance_m", pyRound(Distance(previous, c)))
	}
}

// Verdict mirrors buildings.verdict.
func BuildingVerdict(client schoolClient, p Coord, dklb string) (*pyjson.Object, error) {
	body, err := client.CheckLocation(p.Lon, p.Lat, dklb)
	if err != nil {
		return nil, err
	}
	var data any
	if pyjson.Str(body.Get("code")) == "200" {
		data = body.Get("data")
	}
	obj, ok := data.(*pyjson.Object)
	if !ok {
		return nil, Upstream("学校接口没有返回定位判定，请稍后重试")
	}
	obj.SetDefault("fwMi", 300)
	return obj, nil
}

// BuildingCheck mirrors buildings.check (distance required).
func BuildingCheck(client schoolClient, p Coord, dklb string) (*pyjson.Object, error) {
	data, err := BuildingVerdict(client, p, dklb)
	if err != nil {
		return nil, err
	}
	if data.Get("pcMi") == nil {
		return nil, Upstream("学校接口没有返回定位距离，请稍后重试")
	}
	return data, nil
}

type vec3 [3]float64

func ecef(p Coord) vec3 {
	lat, lon := p.Lat*degRad, p.Lon*degRad
	return vec3{earthR * math.Cos(lat) * math.Cos(lon), earthR * math.Cos(lat) * math.Sin(lon), earthR * math.Sin(lat)}
}

func geo(v vec3) Coord {
	return Coord{math.Atan2(v[1], v[0]) / degRad, math.Atan2(v[2], math.Hypot(v[0], v[1])) / degRad}
}

func dot(a, b vec3) float64 { return a[0]*b[0] + a[1]*b[1] + a[2]*b[2] }

// solveTrilateration mirrors buildings._solve.
func solveTrilateration(points []Coord, dists []float64) (Coord, error) {
	var p [3]vec3
	for i := range points {
		p[i] = ecef(points[i])
	}
	chord := make([]float64, 3)
	for i, d := range dists {
		chord[i] = 2 * earthR * math.Sin(d/(2*earthR))
	}
	var normals [2]vec3
	var rhs [2]float64
	for idx, i := range []int{1, 2} {
		for k := 0; k < 3; k++ {
			normals[idx][k] = 2 * (p[i][k] - p[0][k])
		}
		rhs[idx] = dot(p[i], p[i]) - dot(p[0], p[0]) + chord[0]*chord[0] - chord[i]*chord[i]
	}
	n1, n2, k1, k2 := normals[0], normals[1], rhs[0], rhs[1]
	n1n2 := dot(n1, n2)
	det := dot(n1, n1)*dot(n2, n2) - n1n2*n1n2
	if det <= 1e-6*dot(n1, n1)*dot(n2, n2) {
		return Coord{}, Upstream("三个探点重合了，无法测定坐标")
	}
	along := vec3{n1[1]*n2[2] - n1[2]*n2[1], n1[2]*n2[0] - n1[0]*n2[2], n1[0]*n2[1] - n1[1]*n2[0]}
	a := (k1*dot(n2, n2) - k2*n1n2) / det
	b := (k2*dot(n1, n1) - k1*n1n2) / det
	var anchor vec3
	for k := 0; k < 3; k++ {
		anchor[k] = a*n1[k] + b*n2[k]
	}
	qa := dot(along, along)
	qb := 2 * dot(anchor, along)
	qc := dot(anchor, anchor) - earthR*earthR
	disc := qb*qb - 4*qa*qc
	var roots []float64
	if disc <= 0 {
		roots = []float64{-qb / (2 * qa)}
	} else {
		root := math.Sqrt(disc)
		roots = []float64{(-qb + root) / (2 * qa), (-qb - root) / (2 * qa)}
	}
	var best Coord
	bestErr := math.Inf(1)
	first := true
	for _, t := range roots {
		candidate := geo(vec3{anchor[0] + t*along[0], anchor[1] + t*along[1], anchor[2] + t*along[2]})
		worst := 0.0
		for i, pt := range points {
			worst = math.Max(worst, math.Abs(Distance(candidate, pt)-dists[i]))
		}
		if first || worst < bestErr {
			best, bestErr, first = candidate, worst, false
		}
	}
	return best, nil
}

// LocateBuilding mirrors buildings.locate.
func LocateBuilding(client schoolClient, start Coord, radius float64, dklb string) (Coord, string, error) {
	basePoint, current := start, radius
	for attempt := 0; attempt < locateAttempts; attempt++ {
		var points []Coord
		var dists []float64
		for _, bearing := range probeBearings {
			angle := bearing * degRad
			point := Shift(basePoint, current*math.Sin(angle), current*math.Cos(angle))
			found, err := BuildingCheck(client, point, dklb)
			if err != nil {
				return Coord{}, "", err
			}
			d, _ := pyFloat(found.Get("pcMi"))
			dists = append(dists, d)
			points = append(points, point)
		}
		guess, err := solveTrilateration(points, dists)
		if err != nil {
			return Coord{}, "", err
		}
		verified, err := BuildingCheck(client, guess, dklb)
		if err != nil {
			return Coord{}, "", err
		}
		if d, _ := pyFloat(verified.Get("pcMi")); d <= verifyMaxM {
			return guess, pyjson.StrOr(verified.Get("yxMc"), ""), nil
		}
		basePoint = guess
		minD := dists[0]
		for _, d := range dists {
			minD = math.Min(minD, d)
		}
		current = math.Max(probeRadiusM, probeRadiusRatio*minD)
	}
	return Coord{}, "", Upstream("没能测定这个地址的位置，请稍后重试")
}

// ForStudent mirrors buildings.for_student: (coord, name, verdict, source).
func ForStudent(client schoolClient, name, dklb string) (Coord, string, *pyjson.Object, string, error) {
	schoolName := pyStrip(name)
	hasName := schoolName != ""
	if schoolName != "" {
		if cached, ok := ResolveBuilding(schoolName); ok {
			found, err := BuildingVerdict(client, cached, dklb)
			if err != nil {
				return Coord{}, "", nil, "", err
			}
			if pyjson.Truthy(found.Get("canDk")) {
				return cached, schoolName, found, "cache", nil
			}
		}
	}
	probe, err := BuildingVerdict(client, BuildingBase(), dklb)
	if err != nil {
		return Coord{}, "", nil, "", err
	}
	if schoolName == "" {
		schoolName = pyjson.StrOr(probe.Get("yxMc"), "")
	}
	if pyjson.Truthy(probe.Get("canDk")) && probe.Get("pcMi") == nil {
		return BuildingBase(), schoolName, probe, "base_accepted", nil
	}
	if !hasName {
		if cached, ok := ResolveBuilding(schoolName); ok {
			found, err := BuildingVerdict(client, cached, dklb)
			if err != nil {
				return Coord{}, "", nil, "", err
			}
			if pyjson.Truthy(found.Get("canDk")) {
				return cached, schoolName, found, "cache", nil
			}
		}
	}
	coord, measured, err := LocateBuilding(client, BuildingBase(), probeRadiusM, dklb)
	if err != nil {
		return Coord{}, "", nil, "", err
	}
	label := measured
	if label == "" {
		label = schoolName
	}
	LearnBuilding(label, coord)
	checked, err := BuildingCheck(client, coord, dklb)
	if err != nil {
		return Coord{}, "", nil, "", err
	}
	return coord, label, checked, "located", nil
}

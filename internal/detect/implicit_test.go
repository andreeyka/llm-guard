package detect

import "testing"

func TestImplicitEntities(t *testing.T) {
	g := fixtureEngine(t, "")
	for _, tc := range []struct {
		input string
		want  []string
	}{
		{"Я из Москвы, живу в Ереване.", []string{"city=Москвы", "city=Ереване"}},
		{"город: Великий Устюг сегодня, город: Ладожск завтра", []string{"city=Великий Устюг", "city=Ладожск"}},
		{`city="New Castle" and city='великий устюг'`, []string{"city=New Castle", "city=великий устюг"}},
		{"адрес: г. Москва, ул. Лесная, д. 8", []string{"address=г. Москва, ул. Лесная, д. 8"}},
		{"г.\u00a0Сосновск", []string{"city=Сосновск"}},
		{"г. Сосновск, город: Ладожск", []string{"city=Сосновск", "city=Ладожск"}},
		{`username="lavi.n-7", user='_ab'`, []string{"username=lavi.n-7", "username=_ab"}},
		{"zone Europe/Moscow; MSK; МСК; GMT-05:30; UTC+4", []string{"timezone=Europe/Moscow", "timezone=MSK", "timezone=МСК", "timezone=GMT-05:30", "timezone=UTC+4"}},
		{"мск, UTC+0530, timezone: PST", []string{"timezone=мск", "timezone=UTC+0530", "timezone=PST"}},
		{"2025-05-01T10:00:00+03:00", []string{"timezone=2025-05-01T10:00:00+03:00"}},
		{"2024-02-29 19:30-05:00", []string{"timezone=2024-02-29 19:30-05:00"}},
		{"2025-02-29T19:30:09+03:00", nil},
		{"GPS 55.7558, 37.6173; -33.8700; +151.2100", []string{"coordinates=55.7558, 37.6173", "coordinates=-33.8700; +151.2100"}},
		{"55°45′21″N 37°37′03″E", []string{"coordinates=55°45′21″N 37°37′03″E"}},
		{`velocity="High load"; electricity='free'`, nil},
		{"91.123, 181.456; Europe/NoSuchZone; main.go; report.txt", nil},
		// Ordinary code, logs and transcripts must reach the model unchanged.
		{"now = datetime.now(timezone.utc); t := time.Now().UTC()", nil},
		{"edit README.md and setup.py; if user.name == obj.id {}", nil},
		{"@dataclass\nclass A: pass\nUser: Hello there", nil},
		{"Date: Sat, 28 Nov 2026 17:38:33 GMT; 2026-11-28T17:38:33+00:00 INFO at 12:00 UTC", nil},
		{"losses: 0.45, 0.32 then scale(1.05, 1.05); price 12.50, 99.99", nil},
		{"user: root, coordinates: 55.75, 37.61", []string{"username=root", "coordinates=55.75, 37.61"}},
	} {
		checkParts(t, g, tc.input, tc.want...)
	}
}

// Rules that cannot tell their target from code notation only observe by default.
func TestAmbiguousRulesObserveByDefault(t *testing.T) {
	g := fixtureEngine(t, "").Observer()
	if g == nil {
		t.Fatal("no observe-mode rules")
	}
	checkParts(t, g, "ping api.sever.ru. @ivan_12", "domain_name=api.sever.ru", "username=ivan_12")
	checkParts(t, g, "example.հայ и пример.рф", "domain_name=example.հայ", "domain_name=пример.рф")
}

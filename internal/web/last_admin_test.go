package web

import (
	"context"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/kivraid/kivraid/internal/sources/local"
	"github.com/kivraid/kivraid/internal/store/sqlcgen"
)

// The last-administrator guard counts administrators by group as well as
// by the per-user flag: a group-granted administrator may demote the only
// flagged one, but no action may then take the role away from the last
// administrator left.
func TestLastAdministratorCountsGroupAdmins(t *testing.T) {
	ts, st, root, rootCSRF := adminClient(t)
	ctx := context.Background()
	yves, err := local.NewSource(st).CreateUser(ctx, "yves", "yves@example.com", "Yves", "yves-pass-123", false)
	if err != nil {
		t.Fatal(err)
	}
	grp, err := st.CreateGroup(ctx, sqlcgen.CreateGroupParams{ID: "ops", Name: "ops", Source: "local", CreatedAt: time.Now().UTC()})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.AddUserGroup(ctx, sqlcgen.AddUserGroupParams{UserID: yves.ID, GroupID: grp.ID}); err != nil {
		t.Fatal(err)
	}
	if code, _ := postStatus(t, root, ts.URL+"/admin/groups/"+grp.ID,
		url.Values{"_csrf": {rootCSRF}, "name": {"ops"}, "grants_admin": {"on"}}); code != http.StatusSeeOther {
		t.Fatalf("grant admin to the group: want 303, got %d", code)
	}
	rootUser, err := st.GetUserByUsername(ctx, "root")
	if err != nil {
		t.Fatal(err)
	}

	c := newClient(t)
	login(t, c, ts.URL, "yves", "yves-pass-123")
	csrf := fetchCSRFFromPage(t, c, ts.URL+"/admin/users")

	// Yves, administrator through the group, may demote root, the only
	// administrator by flag.
	if code, _ := postStatus(t, c, ts.URL+"/admin/users/"+rootUser.ID, url.Values{
		"_csrf": {csrf}, "name": {"Root"}, "email": {"root@example.com"}, "active": {"on"},
	}); code != http.StatusSeeOther {
		t.Fatalf("demote root: want 303, got %d", code)
	}

	// Yves is now the last administrator: nothing may remove his role.
	for _, tc := range []struct {
		name, path string
		form       url.Values
	}{
		{"untick grants_admin", "/admin/groups/" + grp.ID, url.Values{"name": {"ops"}}},
		{"remove from the group", "/admin/groups/" + grp.ID + "/members/remove", url.Values{"user_id": {yves.ID}}},
		{"remove the group from the user", "/admin/users/" + yves.ID + "/groups/remove", url.Values{"group_id": {grp.ID}}},
		{"delete the group", "/admin/groups/" + grp.ID + "/delete", url.Values{}},
	} {
		tc.form.Set("_csrf", csrf)
		if code, _ := postStatus(t, c, ts.URL+tc.path, tc.form); code != http.StatusBadRequest {
			t.Errorf("%s: want 400, got %d", tc.name, code)
		}
	}
	if n, err := st.CountActiveAdmins(ctx); err != nil || n != 1 {
		t.Errorf("active administrators: want 1, got %d (%v)", n, err)
	}
}

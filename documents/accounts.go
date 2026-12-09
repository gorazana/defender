// Package documents exposes tenant accounts through core contracts: a data
// source for Documentation and an import target for Data. Access keeps ownership: every call checks Access's
// own permissions in the tenant scope and writes only through Access SQL.
package documents

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/mail"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/gorazana/core/authz"
	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/core/facades"
	"github.com/gorazana/core/kernel/scope"
	"github.com/gorazana/core/readsource"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/database/repositories"
	"github.com/gorazana/defender/domain"
	accesslabels "github.com/gorazana/defender/labels"
	"github.com/gorazana/defender/security"
	"github.com/gorazana/defender/usecases"
)

// Source and target identifiers. Bump the version when fields change meaning.
const (
	SourceID      = "access.tenant_accounts"
	SourceVersion = 1
	TargetID      = "access.tenant_accounts"
	TargetVersion = 1
)

func labels(en, fr string) map[string]string { return map[string]string{"en": en, "fr": fr} }

// Accounts implements ReadSource (and, through Target, ImportTarget) for
// tenant accounts.
type Accounts struct {
	// Checker answers the import and export paths (DataActor).
	Checker func() (contracts.AccountPermissions, error)
	// Allows asks about the actor in scope for the read-source methods
	// (core authz.Allows when nil, ADR-23 R59.8.4).
	Allows    func(ctx context.Context, permission string) (bool, error)
	Passwords func() (contracts.PasswordHasher, error)
	// Invite emails invitations to newly created accounts (by address).
	Invite func(ctx context.Context, emails []string) error
}

var _ corecontracts.ReadSource = (*Accounts)(nil)
var _ corecontracts.SourceFilters = (*Accounts)(nil)
var _ corecontracts.DocumentProfileProvider = (*Accounts)(nil)

// NewAccounts resolves shared services lazily, after every provider registered.
func NewAccounts() *Accounts {
	return &Accounts{
		Checker: func() (contracts.AccountPermissions, error) {
			return security.AccountChecker{}, nil
		},
		Passwords: func() (contracts.PasswordHasher, error) {
			return facades.Resolve[contracts.PasswordHasher](contracts.PasswordHasherBinding)
		},
	}
}

// permitted checks an Access permission for a user in the tenant scope only.
func (a *Accounts) permitted(ctx context.Context, userID uint, ability string) (bool, error) {
	if scope.From(ctx).Tenant == 0 || userID == 0 {
		return false, nil
	}
	checker, err := a.Checker()
	if err != nil {
		return false, err
	}
	return checker.Allows(ctx, userID, ability)
}

// allows authorises a read-source call (ADR-23 R59.8.4): only in a tenant,
// only when actor names the actor in scope (readsource.InScope), and then
// authz on the unchanged ctx. The actor in scope is never substituted.
func (a *Accounts) allows(ctx context.Context, actor corecontracts.ReadActor, ability string) error {
	if scope.From(ctx).Tenant == 0 || !readsource.InScope(ctx, actor) {
		return corecontracts.ErrReadAccessDenied
	}
	ask := a.Allows
	if ask == nil {
		ask = func(ctx context.Context, permission string) (bool, error) { return authz.Allows(ctx, permission) }
	}
	allowed, err := ask(ctx, ability)
	if err != nil {
		return err
	}
	if !allowed {
		return corecontracts.ErrReadAccessDenied
	}
	return nil
}

func (a *Accounts) Schema() corecontracts.ReadSourceSchema {
	return corecontracts.ReadSourceSchema{
		SourceID: SourceID, Owner: "access",
		DataSchema: corecontracts.DataSchema{ID: SourceID + ".record", Version: SourceVersion,
			Labels: labels("Accounts", "Comptes"),
			Fields: []corecontracts.DataField{
				{ID: "full_name", Key: "full_name", Labels: labels("Full name", "Nom complet"), Type: corecontracts.DataType{Kind: "string"}, Required: true},
				{ID: "first_name", Key: "first_name", Labels: labels("First name", "Prénom"), Type: corecontracts.DataType{Kind: "string"}},
				{ID: "last_name", Key: "last_name", Labels: labels("Last name", "Nom"), Type: corecontracts.DataType{Kind: "string"}},
				{ID: "email", Key: "email", Labels: labels("Email", "Courriel"), Type: corecontracts.DataType{Kind: "string", Semantic: "common.email.v1"}, Required: true},
				{ID: "role", Key: "role", Labels: labels("Main role", "Rôle principal"), Type: corecontracts.DataType{Kind: "string"}},
				{ID: "roles", Key: "roles", Labels: labels("Roles", "Rôles"), Type: corecontracts.DataType{Kind: "string"}},
				{ID: "status", Key: "status", Labels: labels("Account status", "Statut du compte"), Type: corecontracts.DataType{Kind: "string"}, Required: true},
			},
		},
		Filters: []corecontracts.ReadFilter{
			{Key: "role", Labels: labels("Role", "Rôle")},
			{Key: "status", Labels: labels("Account status", "Statut du compte")},
		},
		Ability:      "access.users.view",
		MaxBatch:     100,
		Capabilities: []string{corecontracts.DataCapabilityScalar},
	}
}

func (a *Accounts) FilterOptions(ctx context.Context, actor corecontracts.ReadActor, filter string) ([]corecontracts.ReadFilterOption, error) {
	if err := a.allows(ctx, actor, "access.users.view"); err != nil {
		return nil, err
	}
	switch filter {
	case "status":
		return []corecontracts.ReadFilterOption{{Value: domain.StatusActive, Labels: labels("Active", "Actif")}, {Value: domain.StatusInactive, Labels: labels("Inactive", "Inactif")}}, nil
	case "role":
		_, roles, _, _, err := repositories.NewMemberRepositories(ctx)
		if err != nil {
			return nil, err
		}
		list, err := roles.List(ctx)
		if err != nil {
			return nil, err
		}
		out := make([]corecontracts.ReadFilterOption, 0, len(list))
		for _, role := range list {
			title := accesslabels.RoleName(ctx, role.Name, role.DisplayName)
			if title == "" {
				title = role.Name
			}
			out = append(out, corecontracts.ReadFilterOption{Value: strconv.FormatUint(uint64(role.ID), 10), Labels: labels(title, title)})
		}
		return out, nil
	}
	return nil, nil
}

func accountValues(user domain.User, fields []string) map[string]string {
	first, last, _ := strings.Cut(strings.TrimSpace(user.Name), " ")
	var titles []string
	for _, role := range user.Roles {
		title := role.DisplayName
		if title == "" {
			title = role.Name
		}
		titles = append(titles, title)
	}
	status := user.Status
	if status == "" {
		status = domain.StatusActive
	}
	all := map[string]string{"full_name": user.Name, "first_name": first, "last_name": last, "email": user.Email, "roles": strings.Join(titles, ", "), "status": status}
	if len(titles) > 0 {
		all["role"] = titles[0]
	}
	values := map[string]string{}
	for _, field := range fields {
		if value, ok := all[field]; ok {
			values[field] = value
		}
	}
	return values
}

func record(user domain.User, fields []string) corecontracts.ReadRecord {
	values := map[string]corecontracts.DataValue{}
	for key, value := range accountValues(user, fields) {
		values[key] = corecontracts.DataString(value)
	}
	return corecontracts.ReadRecord{Ref: strconv.FormatUint(uint64(user.ID), 10), Label: user.Name, Values: values}
}

func (a *Accounts) DocumentProfiles() []corecontracts.DocumentProfile {
	return []corecontracts.DocumentProfile{{ID: SourceID + ".person", Labels: labels("Account documents", "Documents de compte"), TemplateSchemaID: corecontracts.DocumentSubjectPerson, SourceSchemaID: SourceID + ".record", SourceSchemaVersion: SourceVersion, RequiredCapabilities: []string{corecontracts.DataCapabilityScalar}, Kinds: []string{corecontracts.DocumentKindIDCard, corecontracts.DocumentKindList, corecontracts.DocumentKindCertificate}}}
}

func (a *Accounts) Search(ctx context.Context, actor corecontracts.ReadActor, query corecontracts.ReadQuery) (corecontracts.ReadPage, error) {
	if err := a.allows(ctx, actor, "access.users.view"); err != nil {
		return corecontracts.ReadPage{}, err
	}
	users, _, _, _, err := repositories.NewMemberRepositories(ctx)
	if err != nil {
		return corecontracts.ReadPage{}, err
	}
	q := contracts.UserQuery{Search: strings.TrimSpace(query.Search), Sort: contracts.SortName, Page: max(query.Page, 1), PerPage: min(max(query.PerPage, 1), 100)}
	if role, err := strconv.ParseUint(query.Filters["role"], 10, 64); err == nil {
		q.RoleID = uint(role)
	}
	if domain.ValidStatus(query.Filters["status"]) {
		q.Status = query.Filters["status"]
	}
	page, err := users.Search(ctx, q)
	if err != nil {
		return corecontracts.ReadPage{}, err
	}
	out := corecontracts.ReadPage{Total: int(page.Total)}
	for _, user := range page.Users {
		out.Records = append(out.Records, record(user, query.Fields))
	}
	return out, nil
}

func (a *Accounts) Resolve(ctx context.Context, actor corecontracts.ReadActor, refs []string, fields []string) ([]corecontracts.ReadRecord, error) {
	if err := a.allows(ctx, actor, "access.users.view"); err != nil {
		return nil, err
	}
	if len(refs) > a.Schema().MaxBatch {
		return nil, errors.New("too many records requested at once")
	}
	users, _, _, _, err := repositories.NewMemberRepositories(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]corecontracts.ReadRecord, 0, len(refs))
	for _, ref := range refs {
		id, err := strconv.ParseUint(ref, 10, 64)
		if err != nil {
			return nil, corecontracts.ErrReadRecordNotFound
		}
		user, err := users.Get(ctx, uint(id))
		if errors.Is(err, contracts.ErrUserNotFound) {
			return nil, corecontracts.ErrReadRecordNotFound
		}
		if err != nil {
			return nil, err
		}
		out = append(out, record(*user, fields))
	}
	return out, nil
}

// ImportSchema describes the accepted list of accounts.
func importSchema() corecontracts.ImportSchema {
	return corecontracts.ImportSchema{
		ID: TargetID, Version: TargetVersion, Owner: "access",
		Labels: labels("Accounts (list of people)", "Comptes (liste de personnes)"),
		Notes: labels("Accounts are matched by email. New accounts are invited by email and choose their own password; the status column applies to existing accounts. Listed roles are added; existing roles are kept. You can only assign roles you could grant yourself.",
			"Les comptes sont rapprochés par courriel. Les nouveaux comptes sont invités par courriel et choisissent leur mot de passe ; la colonne de statut s’applique aux comptes existants. Les rôles indiqués sont ajoutés ; les rôles existants sont conservés. Vous ne pouvez attribuer que les rôles que vous pourriez accorder vous-même."),
		Fields: []corecontracts.ImportField{
			{Key: "email", Labels: labels("Email", "Courriel"), Descriptions: labels("Sign-in email; identifies the account", "Courriel de connexion ; identifie le compte"), Example: "j.smith@portal.example", Type: "email", Required: true, Identifier: true, MaxLength: 254},
			{Key: "full_name", Labels: labels("Full name", "Nom complet"), Descriptions: labels("Name shown in the application and on documents", "Nom affiché dans l’application et sur les documents"), Example: "Jordan Smith", Type: "text", Required: true, MaxLength: 200},
			{Key: "status", Labels: labels("Account status", "Statut du compte"), Descriptions: labels("active or inactive, for existing accounts; new accounts are invited", "active ou inactive, pour les comptes existants ; les nouveaux comptes sont invités"), Example: "active", Type: "text", Options: []string{domain.StatusActive, domain.StatusInactive}},
			{Key: "roles", Labels: labels("Roles", "Rôles"), Descriptions: labels("Role names or titles separated by semicolons", "Noms ou intitulés de rôles séparés par des points-virgules"), Example: "member; editor", Type: "list", MaxLength: 500},
		},
		CreateAbility: "access.users.create",
		UpdateAbility: "access.users.update",
		MaxRows:       1000,
	}
}

// target is the import-target view of the adapter; both interfaces name
// their schema method Schema, so each view implements one of them.
type target struct{ *Accounts }

var _ corecontracts.ImportTarget = target{}

// Target returns the import-target view of the accounts adapter.
func (a *Accounts) Target() corecontracts.ImportTarget { return target{a} }

func (t target) Schema() corecontracts.ImportSchema { return importSchema() }

type planned struct {
	plan     corecontracts.ImportPlan
	accounts map[int]repositories.ImportedAccount
}

func issue(line int, field, code, message string) corecontracts.ImportIssue {
	return corecontracts.ImportIssue{Line: line, Field: field, Severity: corecontracts.ImportError, Code: code, Message: message}
}

func (a *Accounts) build(ctx context.Context, actor corecontracts.DataActor, rows []corecontracts.ImportRow) (planned, error) {
	result := planned{accounts: map[int]repositories.ImportedAccount{}}
	if len(rows) > importSchema().MaxRows {
		return result, errors.New("too many rows")
	}
	canCreate, err := a.permitted(ctx, actor.UserID, "access.users.create")
	if err != nil {
		return result, err
	}
	canUpdate, err := a.permitted(ctx, actor.UserID, "access.users.update")
	if err != nil {
		return result, err
	}
	if !canCreate && !canUpdate {
		return result, corecontracts.ErrDataAccessDenied
	}
	users, roles, permissions, _, err := repositories.NewMemberRepositories(ctx)
	if err != nil {
		return result, err
	}
	manage := usecases.NewManageUsers(users, roles, permissions, nil)
	grantable, err := manage.Grantable(ctx, actor.UserID)
	if err != nil {
		return result, err
	}
	type roleRef struct {
		id      uint
		title   string
		allowed bool
	}
	byName := map[string]roleRef{}
	for _, role := range grantable.Roles {
		title := role.DisplayName
		if title == "" {
			title = role.Name
		}
		ref := roleRef{role.ID, accesslabels.RoleName(ctx, role.Name, title), role.Allowed}
		byName[strings.ToLower(role.Name)] = ref
		byName[strings.ToLower(title)] = ref
	}
	seen := map[string]int{}
	for _, row := range rows {
		line := row.Line
		email := strings.ToLower(strings.TrimSpace(row.Values["email"]))
		name := strings.Join(strings.Fields(row.Values["full_name"]), " ")
		status := strings.ToLower(strings.TrimSpace(row.Values["status"]))
		var issues []corecontracts.ImportIssue
		if email == "" {
			issues = append(issues, issue(line, "email", "required", "Email is required"))
		} else if parsed, err := mail.ParseAddress(email); err != nil || parsed.Address != email || len(email) > 254 {
			issues = append(issues, issue(line, "email", "invalid_email", "Email is not a valid address"))
		} else if first, dup := seen[email]; dup {
			issues = append(issues, issue(line, "email", "duplicate", "Email repeats line "+strconv.Itoa(first)))
		} else {
			seen[email] = line
		}
		if name == "" {
			issues = append(issues, issue(line, "full_name", "required", "Full name is required"))
		} else if utf8.RuneCountInString(name) > 200 {
			issues = append(issues, issue(line, "full_name", "too_long", "Full name is longer than 200 characters"))
		}
		if status != "" && !domain.ValidStatus(status) {
			issues = append(issues, issue(line, "status", "invalid_option", "Status must be active or inactive"))
		}
		var roleIDs []uint
		var roleTitles []string
		for _, raw := range strings.FieldsFunc(row.Values["roles"], func(r rune) bool { return r == ';' || r == ',' }) {
			key := strings.ToLower(strings.TrimSpace(raw))
			if key == "" {
				continue
			}
			ref, ok := byName[key]
			switch {
			case !ok:
				issues = append(issues, issue(line, "roles", "unknown_reference", "Role "+strings.TrimSpace(raw)+" does not exist"))
			case !ref.allowed:
				issues = append(issues, issue(line, "roles", "not_permitted", "You cannot grant the role "+ref.title))
			default:
				roleIDs = append(roleIDs, ref.id)
				roleTitles = append(roleTitles, ref.title)
			}
		}
		account := repositories.ImportedAccount{Name: name, Email: email, Status: status, AddRoleIDs: roleIDs}
		action := corecontracts.ImportCreate
		var changes []string
		if len(issues) == 0 {
			existing, err := users.FindByEmail(ctx, email)
			switch {
			case errors.Is(err, contracts.ErrUserNotFound):
				if !canCreate {
					issues = append(issues, issue(line, "email", "not_permitted", "You cannot create accounts"))
				}
				changes = append(changes, "new account (invited by email)")
				for _, title := range roleTitles {
					changes = append(changes, "+ "+title)
				}
			case err != nil:
				return result, err
			default:
				account.ID = existing.ID
				action = corecontracts.ImportUpdate
				allowed, err := manage.CanManage(ctx, actor.UserID, existing)
				if err != nil {
					return result, err
				}
				switch {
				case !canUpdate:
					issues = append(issues, issue(line, "email", "not_permitted", "You cannot update accounts"))
				case !allowed:
					issues = append(issues, issue(line, "email", "protected", "This account has access beyond your own"))
				case existing.ID == actor.UserID && status == domain.StatusInactive:
					issues = append(issues, issue(line, "status", "not_permitted", "You cannot deactivate your own account"))
				}
				if existing.Name != name {
					changes = append(changes, "name: "+existing.Name+" → "+name)
				}
				current := existing.Status
				if current == "" {
					current = domain.StatusActive
				}
				if status != "" && status != current {
					changes = append(changes, "status: "+current+" → "+status)
				} else {
					account.Status = ""
				}
				held := map[uint]bool{}
				for _, role := range existing.Roles {
					held[role.ID] = true
				}
				var add []uint
				for i, id := range roleIDs {
					if !held[id] {
						add = append(add, id)
						changes = append(changes, "+ "+roleTitles[i])
					}
				}
				account.AddRoleIDs = add
				if len(changes) == 0 && len(issues) == 0 {
					action = corecontracts.ImportSkip
				}
			}
		}
		if len(issues) > 0 {
			action = corecontracts.ImportReject
		}
		label := name
		if label == "" {
			label = email
		}
		result.plan.Rows = append(result.plan.Rows, corecontracts.ImportPlanRow{Line: line, Action: action, Label: label, Changes: changes})
		result.plan.Issues = append(result.plan.Issues, issues...)
		if action == corecontracts.ImportCreate || action == corecontracts.ImportUpdate {
			result.accounts[line] = account
		}
	}
	return result, nil
}

func (t target) Plan(ctx context.Context, actor corecontracts.DataActor, rows []corecontracts.ImportRow) (corecontracts.ImportPlan, error) {
	result, err := t.build(ctx, actor, rows)
	return result.plan, err
}

// Apply re-validates and writes all accepted rows in one transaction.
func (t target) Apply(ctx context.Context, actor corecontracts.DataActor, rows []corecontracts.ImportRow, options corecontracts.ImportOptions) (corecontracts.ImportResult, error) {
	result, err := t.build(ctx, actor, rows)
	if err != nil {
		return corecontracts.ImportResult{}, err
	}
	if result.plan.Blocking() && !options.ValidOnly {
		return corecontracts.ImportResult{Plan: result.plan}, errors.New("the import has errors; apply only valid rows or correct the file")
	}
	var accounts []repositories.ImportedAccount
	for _, row := range result.plan.Rows {
		if account, ok := result.accounts[row.Line]; ok {
			accounts = append(accounts, account)
		}
	}
	hash := ""
	if len(accounts) > 0 {
		passwords, err := t.Passwords()
		if err != nil {
			return corecontracts.ImportResult{}, err
		}
		var secret [32]byte
		if _, err := rand.Read(secret[:]); err != nil {
			return corecontracts.ImportResult{}, err
		}
		// The secret is discarded: new accounts cannot sign in until their
		// owner accepts the emailed invitation.
		if hash, err = passwords.Make(hex.EncodeToString(secret[:])); err != nil {
			return corecontracts.ImportResult{}, err
		}
	}
	created, updated, err := repositories.ImportMemberAccounts(ctx, accounts, hash, actor.UserID)
	if err != nil {
		return corecontracts.ImportResult{Plan: result.plan}, err
	}
	invited := []string{}
	for _, account := range accounts {
		if account.ID == 0 {
			invited = append(invited, account.Email)
		}
	}
	if len(invited) > 0 && t.Invite != nil {
		if err := t.Invite(ctx, invited); err != nil {
			return corecontracts.ImportResult{Plan: result.plan}, err
		}
	}
	return corecontracts.ImportResult{Created: created, Updated: updated, Skipped: result.plan.Count(corecontracts.ImportSkip), Rejected: result.plan.Count(corecontracts.ImportReject), Plan: result.plan}, nil
}

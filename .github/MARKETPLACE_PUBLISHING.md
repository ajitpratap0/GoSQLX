# GitHub Marketplace Publishing Guide

This guide explains how to publish the GoSQLX GitHub Action to the GitHub Marketplace.

## Prerequisites

Before publishing, ensure:

- ✅ Action is fully tested (see [ACTION_TESTING_GUIDE.md](ACTION_TESTING_GUIDE.md))
- ✅ `action.yml` is complete and validated
- ✅ README documentation is comprehensive
- ✅ Examples work correctly
- ✅ Repository has proper LICENSE file
- ✅ All security considerations are addressed

## Publishing Steps

### 1. Prepare the Repository

```bash
# Ensure you're on main branch
git checkout main
git pull origin main

# Verify action.yml is valid
cat action.yml

# Test locally first
# (See ACTION_TESTING_GUIDE.md)
```

### 2. Release

Release tags, the GitHub release and the moving `v1` tag are part of the one
release checklist in [CLAUDE.md](../CLAUDE.md#release-workflow). GoReleaser
creates the GitHub release when the version tag is pushed, so do not create one
by hand.

Users can pin `@vX.Y.Z` (never changes), follow `@v1` (latest v1.x.x) or use
`@main` (not recommended for production).

### 3. Configure Marketplace Listing

After the release exists, configure your Marketplace listing:

1. **Action Icon & Color** (in `action.yml`):
```yaml
branding:
  icon: 'check-circle'  # Available icons: https://feathericons.com/
  color: 'blue'         # Available colors: white, yellow, blue, green, orange, red, purple, gray-dark
```

2. **Categories** (during release):
   - Primary category: Continuous integration
   - Secondary category: Code quality

3. **Marketplace README**:
   - The `ACTION_QUICK_REFERENCE.md` content should be the main documentation
   - Consider copying it to root README or having a marketplace-specific version

### 4. Version Management Strategy

**Semantic Versioning:**
- **Major (v2.0.0)**: Breaking changes
- **Minor (v1.1.0)**: New features
- **Patch (v1.0.1)**: Bug fixes

### 5. Update Repository Settings

1. **About section**:
   - Description: "Ultra-fast SQL validation, linting, and formatting - 100x faster than SQLFluff"
   - Website: Link to documentation
   - Topics: `sql`, `validation`, `github-actions`, `linting`, `formatting`, `parser`, `golang`

2. **Repository settings**:
   - Enable "Require contributors to sign off on web-based commits"
   - Protect main branch
   - Enable security alerts

## Post-Publishing Checklist

### Verification

- [ ] Action appears in GitHub Marketplace
- [ ] Can be searched for in Marketplace
- [ ] README displays correctly
- [ ] Icon and branding appear correctly
- [ ] Can be referenced as `@v1` and `@v1.0.0`

### Documentation

- [ ] Add Marketplace badge to main README
- [ ] Update documentation with usage examples
- [ ] Link to Marketplace listing in docs

```markdown
[![GitHub Marketplace](https://img.shields.io/badge/Marketplace-GoSQLX%20Validator-blue.svg?colorA=24292e&colorB=0366d6&style=flat&longCache=true&logo=github)](https://github.com/marketplace/actions/gosqlx-sql-validator)
```

### Testing

- [ ] Test installation from Marketplace
- [ ] Verify all examples work with published version
- [ ] Test on fresh repository

```yaml
# Test in a separate repo
name: Test Published Action
on: [push]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: ajitpratap0/GoSQLX@v1
        with:
          files: '**/*.sql'
```

### Communication

- [ ] Announce release on project README
- [ ] Update CHANGELOG.md
- [ ] Consider blog post or announcement
- [ ] Tweet/social media (optional)

## Marketplace Optimization

### SEO & Discoverability

**Good README structure:**
1. Clear description in first paragraph
2. Feature list with emojis for visual appeal
3. Quick start example
4. Performance metrics
5. Comprehensive documentation
6. Troubleshooting section
7. Links to resources

**Keywords to include:**
- SQL validation
- SQL linting
- SQL formatting
- GitHub Actions
- CI/CD
- PostgreSQL, MySQL, etc.
- Fast/Performance
- Security

### Badges

Add relevant badges to increase trust:

```markdown
[![GitHub Marketplace](https://img.shields.io/badge/Marketplace-GoSQLX-blue.svg)](https://github.com/marketplace/actions/gosqlx-sql-validator)
[![GitHub Release](https://img.shields.io/github/release/ajitpratap0/GoSQLX.svg)](https://github.com/ajitpratap0/GoSQLX/releases)
[![GitHub Stars](https://img.shields.io/github/stars/ajitpratap0/GoSQLX.svg)](https://github.com/ajitpratap0/GoSQLX)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](https://www.apache.org/licenses/LICENSE-2.0)
[![Go Report Card](https://goreportcard.com/badge/github.com/ajitpratap0/GoSQLX)](https://goreportcard.com/report/github.com/ajitpratap0/GoSQLX)
```

## Updating the Action

Release tags, the GitHub release and the moving `v1` tag are part of the one
release checklist in [CLAUDE.md](../CLAUDE.md#release-workflow). GoReleaser
creates the GitHub release when the version tag is pushed, so do not create one
by hand.

## Marketplace Analytics

Monitor your action's performance:

1. **Insights tab** on GitHub:
   - Traffic (views, clones)
   - Popular content
   - Referring sites

2. **Marketplace statistics**:
   - Installation count
   - Workflow runs
   - User feedback

3. **GitHub API** for programmatic access:
```bash
# Get action statistics
gh api repos/ajitpratap0/GoSQLX/actions
```

## Support & Maintenance

### Issue Management

Set up issue templates for action-specific issues:

```yaml
# .github/ISSUE_TEMPLATE/action-bug.yml
name: Action Bug Report
description: Report a bug with the GitHub Action
labels: ["github-action", "bug"]
body:
  - type: textarea
    attributes:
      label: Action Configuration
      description: Your action.yml configuration
      render: yaml
  - type: textarea
    attributes:
      label: Expected Behavior
  - type: textarea
    attributes:
      label: Actual Behavior
  - type: textarea
    attributes:
      label: Logs
      description: Relevant GitHub Actions logs
```

### Responding to Issues

- Monitor issues tagged with `github-action`
- Provide timely responses
- Ask for workflow examples and logs
- Create reproductions when possible

### Deprecation Policy

If deprecating features:

1. Announce in release notes
2. Add deprecation warnings in action output
3. Provide migration guide
4. Maintain old versions for 6-12 months
5. Clearly document end-of-life dates

## Security Considerations

### Action Security

- ✅ No secrets in action code
- ✅ Use pinned versions for dependencies
- ✅ Regular security updates
- ✅ SARIF upload for code scanning (if applicable)

### Permissions

Document required permissions:

```yaml
permissions:
  contents: read        # For checkout
  pull-requests: write  # For PR comments (optional)
```

### Security Policy

Create `.github/SECURITY.md`:

```markdown
# Security Policy

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 1.x     | :white_check_mark: |
| < 1.0   | :x:                |

## Reporting Vulnerabilities

Please report security vulnerabilities to security@example.com
```

## Resources

### Official Documentation

- [GitHub Actions: Publishing actions](https://docs.github.com/en/actions/creating-actions/publishing-actions-in-github-marketplace)
- [GitHub Actions: Metadata syntax](https://docs.github.com/en/actions/creating-actions/metadata-syntax-for-github-actions)
- [GitHub Actions: Branding](https://docs.github.com/en/actions/creating-actions/metadata-syntax-for-github-actions#branding)

### Tools

- [actionlint](https://github.com/rhysd/actionlint) - Linter for GitHub Actions
- [act](https://github.com/nektos/act) - Run actions locally
- [GitHub CLI](https://cli.github.com/) - Manage releases

### Examples

- [actions/checkout](https://github.com/actions/checkout)
- [actions/setup-go](https://github.com/actions/setup-go)
- [tj-actions/changed-files](https://github.com/tj-actions/changed-files)

## Troubleshooting

### Action Not Appearing in Marketplace

- Verify `action.yml` is in repository root
- Check release is marked "Publish to Marketplace"
- Ensure repository is public
- Wait 5-10 minutes for indexing

### Branding Not Showing

- Verify icon name from [Feather Icons](https://feathericons.com/)
- Check color is one of the allowed values
- Clear browser cache

### Version Tags Not Working

```bash
# Compare what v1 and the release tag point to
git ls-remote --tags origin 'v1' 'v1^{}' 'vX.Y.Z' 'vX.Y.Z^{}'
```

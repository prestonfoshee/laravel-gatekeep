# Upgrade

`v1.0.0` is the first tagged release. There is no previous stable tag to migrate from. An application that already requires the package as `dev-main` or `@dev` from a path checkout can stay on that checkout, or switch to the stable constraint after Packagist lists the tag:

```bash
composer require prestonfoshee/laravel-gatekeep:^1.0
```

Publish config and migrations if you have not already:

```bash
php artisan vendor:publish --tag=gatekeep-config
php artisan vendor:publish --tag=gatekeep-migrations
php artisan migrate
```

Nothing in the connection JSON shape changes in this release. `config` stays encrypted. The route names stay `gatekeep.*` under the `/sso` prefix. PHP 8.2–8.4 and Laravel 12 or 13 remain the supported range. `web-token/jwt-library` stays `^4.3` so PHP 8.2 can resolve a release. Do not widen it to `^4.0`.

## Package version and path installs

The core package and `packages/admin` do not set `version` in `composer.json`. Composer skips a git tag when that field is present and does not match the tag, so a committed `dev-main` version would keep `v1.0.0` off Packagist.

Path installs still resolve as `dev-main`. The demo and the monorepo path repositories set `options.versions` to `dev-main`. That is what the old `version` field was for: the demo image excludes `.git`, and a feature branch would otherwise report its own branch name. `composer require ...:@dev` keeps working from a checkout.

## Cutting v1.0.0

The release workflow is `.github/workflows/release.yml`.

- Pushing a tag `v1.0.0` (or any `v*.*.*`) to the GitHub repository creates a GitHub release. The body is the matching `## [1.0.0]` section of `CHANGELOG.md`.
- Running the workflow manually on `main` with the version `1.0.0` creates that tag and the release.
- If `PACKAGIST_USERNAME` and `PACKAGIST_TOKEN` are repository secrets, the workflow asks Packagist to update `https://github.com/prestonfoshee/laravel-gatekeep`. Without those secrets the release still publishes and the log says Packagist was skipped.

Register the package once at [Packagist](https://packagist.org/packages/submit) with the GitHub repository URL. Packagist's GitHub hook updates on later tags. The workflow POST is the same update for a token you store yourself.

The docs site is `.github/workflows/docs.yml`. It builds the VitePress app on every pull request and deploys to GitHub Pages when the workflow runs on `main`. The site base path is `/laravel-gatekeep/`. In the repository settings, set Pages to deploy from GitHub Actions before the first main deploy. Until that setting is saved, the workflow can build and the Pages URL stays unpublished.

## Not in this upgrade

Single logout, SCIM, and DNS TXT domain verification are not part of `v1.0.0`. Enabling them later will be a new release, not a config flag in this one.

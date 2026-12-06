import { expect, test } from '@playwright/test';

async function signIn(page, url, tenant, username, accountName) {
    await page.goto(url);
    await expect(page.getByTestId('tenant-key')).toHaveText(tenant);
    await page.getByTestId('sso-login').click();
    await page.locator('#username').fill(username);
    await page.locator('#password').fill('password');
    await page.locator('#kc-login').click();
    await expect(page.getByTestId('account-name')).toHaveText(accountName);
}

test('acme signs in through Keycloak SAML', async ({ page }) => {
    await signIn(
        page,
        'https://acme.test:8443/login',
        'acme',
        'ada',
        'Ada Lovelace',
    );
    await expect(page).toHaveURL(/acme\.test:8443\/dashboard/);
});

test('globex signs in through Keycloak OIDC', async ({ page }) => {
    await signIn(
        page,
        'https://globex.test:8443/login',
        'globex',
        'grace',
        'Grace Hopper',
    );
    await expect(page).toHaveURL(/globex\.test:8443\/dashboard/);
});

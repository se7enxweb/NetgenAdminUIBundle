<?php

declare(strict_types=1);

namespace Netgen\Bundle\AdminUIBundle\EventListener;

use eZ\Publish\API\Repository\Repository;
use eZ\Publish\Core\MVC\ConfigResolverInterface;
use eZ\Publish\Core\MVC\Legacy\Event\PostBuildKernelEvent;
use eZ\Publish\Core\MVC\Legacy\LegacyEvents;
use Netgen\Bundle\AdminUIBundle\Service\AdminUIConfiguration;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\KernelEvents;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorageInterface;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Core\Authorization\AuthorizationCheckerInterface;

class SecurityListener implements EventSubscriberInterface
{
    private RequestStack $requestStack;
    private Repository $repository;
    private ConfigResolverInterface $configResolver;
    private TokenStorageInterface $tokenStorage;
    private AuthorizationCheckerInterface $authorizationChecker;
    private AdminUIConfiguration $adminUIConfiguration;
    /** @var array<string, string[]> Siteaccess groups from %ezpublish.siteaccess.groups% */
    private array $siteaccessGroups;

    public function __construct(
        RequestStack $requestStack,
        Repository $repository,
        ConfigResolverInterface $configResolver,
        TokenStorageInterface $tokenStorage,
        AuthorizationCheckerInterface $authorizationChecker,
        AdminUIConfiguration $adminUIConfiguration,
        array $siteaccessGroups = []
    ) {
        $this->requestStack = $requestStack;
        $this->repository = $repository;
        $this->configResolver = $configResolver;
        $this->tokenStorage = $tokenStorage;
        $this->authorizationChecker = $authorizationChecker;
        $this->adminUIConfiguration = $adminUIConfiguration;
        $this->siteaccessGroups = $siteaccessGroups;
    }

    public static function getSubscribedEvents(): array
    {
        return [
            // Priority 44: must run AFTER eZ Platform's SiteAccessMatchListener (priority 45),
            // so that $request->attributes->get('siteaccess') is already populated, allowing
            // us to skip the redirect for non-admin siteaccesses (e.g. 'en', 'de').
            // Must remain BEFORE the URL-alias forward listener (priority 10), which calls
            // $event->getKernel()->handle() and stopPropagation(), and BEFORE the security
            // firewall context listener (priority 8) — authentication is checked via the session.
            KernelEvents::REQUEST                  => ['onKernelRequest', 44],
            LegacyEvents::POST_BUILD_LEGACY_KERNEL => ['onKernelBuilt', 255],
        ];
    }

    /**
     * Internal Symfony path prefixes that must never be used as a login redirect target.
     * Also covers eZ Platform internal content view paths that the user never visited
     * directly (produced by the URL-alias redirect, e.g. /content/view/full/2).
     */
    private const INTERNAL_PATH_PREFIXES = [
        '/_wdt',
        '/_profiler',
        '/_error',
        '/kernel',
        '/content/view/full/',
        '/content/view/embed/',
        '/content/view/plain/',
    ];

    /**
     * Redirects unauthenticated users to the login page for any route that
     * is not a public/static-asset path, preventing the legacy login screen
     * from appearing (e.g. on "/" or "/content/search").
     */
    public function onKernelRequest(RequestEvent $event): void
    {
        if (!$event->isMainRequest()) {
            return;
        }

        $request  = $event->getRequest();
        $pathInfo = $request->getPathInfo();

        // Only enforce the admin login redirect for siteaccesses that belong to an
        // admin group (ngadmin_group, admin_group, legacy_group — as declared in
        // app/config yaml). Frontend/user siteaccesses (e.g. 'en', 'de') are left alone.
        // We fire at priority 44, after SiteAccessMatchListener (45), so the siteaccess
        // attribute is always populated. If somehow null, skip as a safe fallback.
        $siteaccess = $request->attributes->get('siteaccess');
        if ($siteaccess === null || !$this->isAdminSiteaccess($siteaccess->name)) {
            return;
        }

        // Legacy-mode siteaccesses (e.g. legacy_admin with legacy_mode: true) are fully
        // self-contained — the legacy kernel handles its own authentication, login form
        // and RequireUserLogin redirects. We leave them alone entirely.
        // LegacyResponseManager now reads legacy_mode per-request (not at construction time),
        // so 404/403 results from the legacy kernel are returned as proper HTTP responses
        // rather than thrown Symfony exceptions.
        if ($this->configResolver->getParameter('legacy_mode') === true) {
            return;
        }

        // Guard: allow auth-related paths even when they carry a siteaccess prefix.
        // e.g. /ngadminui/login must be treated the same as /login.
        // We use suffix matching so /{siteaccess}/login is recognised correctly.
        if ($this->isAuthPathWithSiteaccess($pathInfo)) {
            return;
        }

        // The pages for a forgotten password are made for visitors who cannot sign in.
        if (preg_match('#^(/[^/\s]+)?/user/(forgot-password(/login|/migration)?|reset-password/[^/\s]+)$#D', $pathInfo)) {
            return;
        }

        // Skip internal Symfony paths (toolbar, profiler, error pages) entirely —
        // do not redirect and do not store them as a login target.
        foreach (self::INTERNAL_PATH_PREFIXES as $prefix) {
            if (strpos($pathInfo, $prefix) === 0) {
                return;
            }
        }

        // Allow static-asset prefixes from the public_paths config (e.g. /bundles/, /design/)
        // We skip the bare "/" entry so the root path itself is still protected.
        foreach ($this->adminUIConfiguration->getPublicPaths() as $publicPath) {
            if ($publicPath !== '/' && strpos($pathInfo, $publicPath) === 0) {
                return;
            }
        }

        if ($this->isUserAuthenticated()) {
            return;
        }

        // Build the login redirect as an absolute URL.
        // When the siteaccess is URI-matched (e.g. /ngadminui/content/search), eZ Platform sets
        // 'semanticPathinfo' to the path with the siteaccess segment stripped (/content/search).
        // The difference in length gives us the /ngadminui prefix to prepend to /login.
        // Edge case: when pathInfo has no trailing slash (e.g. '/ngadminui') and semanticPathinfo
        // is '/', the arithmetic strlen('/ngadminui') - strlen('/') = 9 cuts the last character.
        // Fix: pad pathInfo with a trailing slash before subtracting, then rtrim it back off.
        $semanticPath        = $request->attributes->get('semanticPathinfo', $pathInfo);
        if ($semanticPath !== $pathInfo) {
            $padded              = (substr($pathInfo, -1) === '/') ? $pathInfo : $pathInfo . '/';
            $uriSiteaccessPrefix = rtrim(substr($padded, 0, strlen($padded) - strlen($semanticPath)), '/');
        } else {
            $uriSiteaccessPrefix = '';
        }

        $loginUrl = $request->getSchemeAndHttpHost()
            . $request->getBaseUrl()
            . $uriSiteaccessPrefix
            . $this->adminUIConfiguration->getLoginPath();

        if ($request->hasSession()) {
            $session        = $request->getSession();
            $sessionKey     = '_security.ezpublish_front.target_path';
            $existingTarget = $session->get($sessionKey, '');

            // Store the full absolute URL of the original request as the post-login target.
            // getUri() returns scheme + host + path + query — no manual assembly needed.
            $originalUri = $request->getUri();

            // Only write when empty or currently an auth URL (would loop).
            if (!$existingTarget || $this->isAuthPathWithSiteaccess(parse_url($existingTarget, PHP_URL_PATH) ?? $existingTarget)) {
                // If the original URI is an eZ internal content/view path (produced by the
                // URL-alias forward), store "/" instead so the user lands on the home page.
                $storedUri = (strpos($request->getPathInfo(), '/content/view/full/2') === 0)
                    ? $request->getSchemeAndHttpHost() . $request->getBaseUrl() . '/'
                    : $originalUri;
                $session->set($sessionKey, $storedUri);
            }
        }

        $event->setResponse(new RedirectResponse($loginUrl));
    }

    /**
     * Returns true when the named siteaccess belongs to one of the configured
     * admin siteaccess groups (ngadmin_group, admin_group, legacy_group, ...).
     */
    private function isAdminSiteaccess(string $siteaccessName): bool
    {
        foreach ($this->adminUIConfiguration->getAdminGroupNames() as $adminGroup) {
            if (
                isset($this->siteaccessGroups[$adminGroup]) &&
                in_array($siteaccessName, $this->siteaccessGroups[$adminGroup], true)
            ) {
                return true;
            }
        }

        return false;
    }

    /**
     * Returns true when $path matches any auth path (login / logout / login_check),
     * supporting an optional leading siteaccess segment, e.g. /ngadminui/login.
     * Uses suffix matching: the path must end with one of the configured auth suffixes.
     */
    private function isAuthPathWithSiteaccess(string $path): bool
    {
        foreach ([
            $this->adminUIConfiguration->getLoginPath(),
            $this->adminUIConfiguration->getLogoutPath(),
            $this->adminUIConfiguration->getLoginCheckPath(),
        ] as $authSuffix) {
            // Exact match (e.g. /login) or with siteaccess prefix (e.g. /ngadminui/login)
            if ($path === $authSuffix || substr($path, -strlen($authSuffix)) === $authSuffix) {
                return true;
            }
        }

        return false;
    }

    /**
     * Performs actions related to security once the legacy kernel has been built.
     */
    public function onKernelBuilt(PostBuildKernelEvent $event): void
    {
        $currentRequest = $this->requestStack->getCurrentRequest();

        // Ignore if there is no active web request or the user is not authenticated.
        // Note: we intentionally do NOT guard on ezpWebBasedKernelHandler here.
        // ezpKernelTreeMenu is NOT a subclass of ezpWebBasedKernelHandler, yet it still
        // requires eZUserLoggedInID in the session — without it the treemenu sub-kernel
        // runs as anonymous and returns empty children. The $currentRequest !== null check
        // is sufficient to scope this to real HTTP contexts.
        if (
            $currentRequest === null
            || !$this->isUserAuthenticated()
        ) {
            return;
        }

        // Set eZUserLoggedInID so the legacy kernel recognises the authenticated user.
        //
        // We use the Symfony session directly ($currentRequest->getSession()->set()), NOT
        // \eZSession::set(). The reason is subtle but critical:
        //
        // \eZSession::set() calls eZSession::start() when eZSession::$hasStarted === false.
        // eZSession::init() — the only method that marks $hasStarted = true without calling
        // session_start() — is only invoked from CLIHandler, never during web requests.
        // Therefore $hasStarted is always false here, and eZSession::start() → forceStart()
        // → sessionStart() → session_start() fires a second time. Symfony's NativeSessionStorage
        // already opened the PHP session, so PHP emits E_NOTICE "session already active".
        // Symfony's debug error handler converts that notice to an \ErrorException, which
        // aborts the legacy kernel mid-execution — breaking login entirely.
        //
        // Using getSession()->set() is correct: the legacy bridge configures eZSession with
        // $namespace = '_sf2_attributes', which is exactly the storage key used by Symfony's
        // AttributeBag. Both APIs write to $_SESSION['_sf2_attributes']['eZUserLoggedInID'],
        // so the legacy kernel's eZSession::get('eZUserLoggedInID') reads back the same value.
        $userId = $this->repository->getPermissionResolver()->getCurrentUserReference()->getUserId();
        $currentRequest->getSession()->set( 'eZUserLoggedInID', $userId );
    }

    /**
     * Checks if the current user is authenticated.
     *
     * Primary: uses the TokenStorage (populated by the security firewall at priority 8).
     * Fallback: reads the serialized token directly from the session when the security
     * context listener has not run yet (i.e., when we fire at priority > 8).
     * The firewall session key for "ezpublish_front" is "_security_ezpublish_front".
     */
    protected function isUserAuthenticated(): bool
    {
        // Primary path: TokenStorage already populated (priority ≤ 8)
        $token = $this->tokenStorage->getToken();
        if ($token instanceof TokenInterface) {
            return $this->authorizationChecker->isGranted('IS_AUTHENTICATED_REMEMBERED');
        }

        // Fallback path: read the serialized token from the session directly.
        // Used when we run at priority > 8, before the security context listener.
        $request = $this->requestStack->getCurrentRequest();
        if ($request === null || !$request->hasSession()) {
            return false;
        }

        $session = $request->getSession();
        $tokenData = $session->get('_security_ezpublish_front');

        if ($tokenData === null) {
            return false;
        }

        // If the serialized token does not identify an AnonymousToken, the user
        // logged in with real credentials and is considered authenticated.
        return strpos($tokenData, 'AnonymousToken') === false;
    }
}

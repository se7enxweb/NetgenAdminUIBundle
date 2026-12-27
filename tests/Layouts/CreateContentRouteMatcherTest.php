<?php

declare(strict_types=1);

namespace Netgen\Bundle\AdminUIBundle\Tests\Layouts;

use Ibexa\Core\MVC\Symfony\SiteAccess;
use Netgen\Bundle\AdminUIBundle\Layouts\CreateContentRouteMatcher;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Config\Loader\LoaderInterface;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Routing\Route;
use Symfony\Component\Routing\RouteCollection;
use Symfony\Component\Routing\Router;

final class CreateContentRouteMatcherTest extends TestCase
{
    /**
     * @dataProvider provideRequests
     */
    public function testMatchRequest(string $path, ?SiteAccess $siteAccess, string $expectedController): void
    {
        $routes = new RouteCollection();
        $routes->add('nglayouts_ezadmin_create_content', new Route('/create', ['_controller' => 'layouts']));
        $routes->add('fos_http_cache.user_context_hash', new Route('/_fos_user_context_hash', ['_controller' => 'hash']));
        $loader = $this->createMock(LoaderInterface::class);
        $loader->method('load')->willReturn($routes);

        $request = Request::create($path);
        if ($siteAccess !== null) {
            $request->attributes->set('siteaccess', $siteAccess);
        }

        $match = (new CreateContentRouteMatcher(new Router($loader, 'routes'), ['ngadminui']))->matchRequest($request);

        self::assertSame($expectedController, $match['_controller']);
    }

    public static function provideRequests(): iterable
    {
        yield 'user context hash, matched without a siteaccess' => ['/_fos_user_context_hash', null, 'hash'];
        yield 'route of the layouts without a siteaccess' => ['/create', null, 'layouts'];
        yield 'other siteaccess' => ['/create', new SiteAccess('site'), 'layouts'];
        yield 'administration' => ['/create', new SiteAccess('ngadminui'), 'netgen_admin_ui.controller.create_content'];
        yield 'other route in the administration' => ['/_fos_user_context_hash', new SiteAccess('ngadminui'), 'hash'];
    }
}

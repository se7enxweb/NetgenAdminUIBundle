<?php

declare(strict_types=1);

namespace Netgen\Bundle\AdminUIBundle\Tests\EventListener;

use eZ\Publish\API\Repository\Repository;
use eZ\Publish\Core\MVC\ConfigResolverInterface;
use eZ\Publish\Core\MVC\Symfony\SiteAccess;
use Netgen\Bundle\AdminUIBundle\EventListener\SecurityListener;
use Netgen\Bundle\AdminUIBundle\Service\AdminUIConfiguration;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\HttpKernel\HttpKernelInterface;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorageInterface;
use Symfony\Component\Security\Core\Authorization\AuthorizationCheckerInterface;

class SecurityListenerTest extends TestCase
{
    /**
     * @dataProvider openPages
     */
    public function testVisitorReachesThePage(string $path): void
    {
        $this->assertNull($this->redirectFor($path));
    }

    public function openPages(): array
    {
        return [
            ['/login'],
            ['/ngadminui/login'],
            ['/user/forgot-password'],
            ['/user/forgot-password/login'],
            ['/user/forgot-password/migration'],
            ['/user/reset-password/0123456789abcdef'],
            ['/ngadminui/user/forgot-password'],
            ['/ngadminui/user/reset-password/0123456789abcdef'],
        ];
    }

    /**
     * @dataProvider closedPages
     */
    public function testVisitorIsSentToTheSignIn(string $path): void
    {
        $this->assertSame('http://localhost/login', $this->redirectFor($path));
    }

    public function closedPages(): array
    {
        return [
            ['/'],
            ['/content/dashboard'],
            ['/user/settings/list'],
            ['/user/change-password'],
            ['/user/forgot-password-x'],
            ['/user/forgot-password/x'],
            ["/user/forgot-password\n"],
            ['/a/b/user/forgot-password'],
            ['/user/reset-password'],
            ['/user/reset-password/'],
            ['/user/reset-password/x/y'],
            ["/user/reset-password/x\n"],
            ['/a/b/user/reset-password/x'],
            ['/content/dashboard/user/reset-password/x'],
        ];
    }

    private function redirectFor(string $path): ?string
    {
        $configResolver = $this->createMock(ConfigResolverInterface::class);
        $configResolver->method('getParameter')->willReturn(false);

        $request = $this->getMockBuilder(Request::class)->setMethods(['getPathInfo'])->getMock();
        $request->method('getPathInfo')->willReturn($path);
        $request->headers->set('HOST', 'localhost');
        $request->attributes->set('siteaccess', new SiteAccess('ngadminui', 'test'));

        $requestStack = new RequestStack();
        $requestStack->push($request);

        $listener = new SecurityListener(
            $requestStack,
            $this->createMock(Repository::class),
            $configResolver,
            $this->createMock(TokenStorageInterface::class),
            $this->createMock(AuthorizationCheckerInterface::class),
            new AdminUIConfiguration(['admin_group_names' => ['ngadmin_group'], 'public_paths' => ['/', '/bundles/']]),
            ['ngadmin_group' => ['ngadminui']]
        );

        // The class of the event differs between the kernels this bundle supports.
        $eventClass = (new \ReflectionMethod($listener, 'onKernelRequest'))->getParameters()[0]->getType()->getName();
        $event = new $eventClass($this->createMock(HttpKernelInterface::class), $request, 1);
        $listener->onKernelRequest($event);

        return $event->hasResponse() ? $event->getResponse()->getTargetUrl() : null;
    }
}

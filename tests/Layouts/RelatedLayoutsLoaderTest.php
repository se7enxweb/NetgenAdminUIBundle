<?php

namespace Netgen\Bundle\AdminUIBundle\Tests\Layouts;

use Doctrine\DBAL\DriverManager;
use Ibexa\Contracts\Core\Repository\Values\Content\ContentInfo;
use Ibexa\Core\Repository\Values\Content\Location;
use Netgen\Bundle\AdminUIBundle\Layouts\RelatedLayoutsLoader;
use Netgen\Layouts\API\Service\LayoutService;
use Netgen\Layouts\API\Values\Layout\Layout;
use Netgen\Layouts\Ibexa\Persistence\LayoutUsageLoader;
use Netgen\Layouts\Persistence\Exponential\Gateway;
use Netgen\Layouts\Persistence\Exponential\LayoutTypeFilter;
use Netgen\Layouts\Persistence\Handler\BlockHandlerInterface;
use Netgen\Layouts\Persistence\Handler\CollectionHandlerInterface;
use Netgen\Layouts\Persistence\Handler\LayoutHandlerInterface;
use Netgen\Layouts\Persistence\Storage\StorageSelector;
use Netgen\Layouts\Persistence\Values\Block\Block as PersistenceBlock;
use Netgen\Layouts\Persistence\Values\Collection\Collection;
use Netgen\Layouts\Persistence\Values\Collection\Item;
use Netgen\Layouts\Persistence\Values\Layout\Layout as PersistenceLayout;
use PHPUnit\Framework\TestCase;
use Ramsey\Uuid\UuidInterface;

class RelatedLayoutsLoaderTest extends TestCase
{
    private const FRONTPAGE = '81168ed3-86f9-55ea-b153-101f96f2c136';
    private const ARTICLE = '71cbe281-430c-51d5-8e21-c3cc4e656dac';
    private const OTHER = 'd8e55af7-cf62-5f28-ae15-331b457d82e9';

    /**
     * @var \Doctrine\DBAL\Connection
     */
    private $connection;

    protected function setUp(): void
    {
        if (!interface_exists(LayoutService::class)) {
            self::markTestSkipped('Exponential Platform Layouts is not installed.');
        }

        $this->connection = DriverManager::getConnection(['driver' => 'pdo_sqlite', 'memory' => true]);
    }

    public function testReadsThePlatformTablesWithoutTheUsageLoader(): void
    {
        $this->createPlatformLayouts();

        self::assertSame(['Article', 'Frontpage'], $this->loadNames(null));
    }

    public function testReadsThePlatformTablesIfTheyAreSelected(): void
    {
        $this->createPlatformLayouts();

        self::assertSame(
            ['Article', 'Frontpage'],
            $this->loadNames($this->createUsageLoader(StorageSelector::STORAGE_PLATFORM))
        );
    }

    /**
     * There are no platform tables here, so a query on them would fail.
     */
    public function testReadsTheLayoutsOfExponentialIfTheyAreSelected(): void
    {
        self::assertSame(['Frontpage'], $this->loadNames($this->createUsageLoader(StorageSelector::STORAGE_EXPONENTIAL)));
    }

    /**
     * @return string[]
     */
    private function loadNames(?LayoutUsageLoader $usageLoader): array
    {
        $names = [self::FRONTPAGE => 'Frontpage', self::ARTICLE => 'Article', self::OTHER => 'Other'];

        $layoutService = $this->createMock(LayoutService::class);
        $layoutService->method('loadLayout')->willReturnCallback(
            static function (UuidInterface $uuid) use ($names): Layout {
                return Layout::fromArray(['id' => $uuid, 'name' => $names[$uuid->toString()]]);
            }
        );

        $location = new Location(['id' => 42, 'contentInfo' => new ContentInfo(['id' => 24])]);

        return array_map(
            static function (Layout $layout): string {
                return $layout->getName();
            },
            (new RelatedLayoutsLoader($layoutService, $this->connection, $usageLoader))->loadRelatedLayouts($location)
        );
    }

    private function createUsageLoader(string $storage): LayoutUsageLoader
    {
        if (!class_exists(LayoutUsageLoader::class)) {
            self::markTestSkipped('The installed layouts-ibexa has no usage loader.');
        }

        $gateway = new Gateway($this->connection, new LayoutTypeFilter([]));

        $layoutHandler = $this->createMock(LayoutHandlerInterface::class);
        $layoutHandler->method('loadAllLayouts')->willReturn([
            PersistenceLayout::fromArray(['id' => 1, 'uuid' => self::FRONTPAGE, 'name' => 'Frontpage']),
            PersistenceLayout::fromArray(['id' => 2, 'uuid' => self::OTHER, 'name' => 'Other']),
        ]);

        $blockHandler = $this->createMock(BlockHandlerInterface::class);
        $blockHandler->method('loadLayoutBlocks')->willReturnCallback(
            static function (PersistenceLayout $layout): array {
                return [PersistenceBlock::fromArray(['id' => $layout->id])];
            }
        );

        $collectionHandler = $this->createMock(CollectionHandlerInterface::class);
        $collectionHandler->method('loadCollections')->willReturnCallback(
            static function (PersistenceBlock $block): array {
                return [Collection::fromArray(['id' => $block->id])];
            }
        );
        $collectionHandler->method('loadCollectionItems')->willReturnCallback(
            static function (Collection $collection): array {
                return [Item::fromArray(['valueType' => 'ibexa_location', 'value' => $collection->id === 1 ? '42' : '43'])];
            }
        );

        return new LayoutUsageLoader(
            $this->connection,
            new StorageSelector($gateway, $storage),
            $gateway,
            $layoutHandler,
            $blockHandler,
            $collectionHandler
        );
    }

    private function createPlatformLayouts(): void
    {
        foreach ([
            'CREATE TABLE nglayouts_layout (id INTEGER, status INTEGER, uuid TEXT, name TEXT)',
            'CREATE TABLE nglayouts_block (id INTEGER, status INTEGER, layout_id INTEGER)',
            'CREATE TABLE nglayouts_block_collection (block_id INTEGER, block_status INTEGER, collection_id INTEGER, collection_status INTEGER)',
            'CREATE TABLE nglayouts_collection_item (collection_id INTEGER, status INTEGER, value_type TEXT, value TEXT)',
        ] as $sql) {
            $this->connection->executeStatement($sql);
        }

        // The first is related by its location, the second by its content
        $items = [
            [self::FRONTPAGE, 'Frontpage', 'ibexa_location', '42'],
            [self::ARTICLE, 'Article', 'ibexa_content', '24'],
            [self::OTHER, 'Other', 'ibexa_location', '24'],
        ];
        foreach ($items as $index => [$uuid, $name, $valueType, $value]) {
            $id = $index + 1;
            $this->connection->insert('nglayouts_layout', ['id' => $id, 'status' => 1, 'uuid' => $uuid, 'name' => $name]);
            $this->connection->insert('nglayouts_block', ['id' => $id, 'status' => 1, 'layout_id' => $id]);
            $this->connection->insert('nglayouts_block_collection', ['block_id' => $id, 'block_status' => 1, 'collection_id' => $id, 'collection_status' => 1]);
            $this->connection->insert('nglayouts_collection_item', ['collection_id' => $id, 'status' => 1, 'value_type' => $valueType, 'value' => $value]);
        }
    }
}

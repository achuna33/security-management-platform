<?php
// M-P2 Symfony：#[Route] 属性路由入口 + Doctrine createQuery + bag Source
namespace App\Controller;

use Symfony\Component\Routing\Attribute\Route;

class UserController
{
    #[Route('/user/search', name: 'user_search')]
    public function search($request)
    {
        $keyword = $request->query->get('q');
        $dql = "SELECT u FROM App\Entity\User u WHERE u.name LIKE '%" . $keyword . "%'";
        return $this->em->createQuery($dql)->getResult();
    }

    public function unrouted($request)
    {
        // 无路由属性：NOT_REACHABLE 对照（同 sink 不应报 PROVEN）
        $q = $request->query->get('q');
        return $this->em->createQuery("SELECT u WHERE u.id = " . $q);
    }
}

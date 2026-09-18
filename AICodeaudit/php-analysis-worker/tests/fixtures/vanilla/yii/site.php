<?php
// M-P2 Yii：Yii::$app->request->get（静态属性链 Source）+ db->createCommand（Sink）
namespace app\controllers;

class SiteController
{
    public function actionSearch()
    {
        $kw = \Yii::$app->request->get('q');
        return \Yii::$app->db->createCommand("SELECT * FROM product WHERE name LIKE '%" . $kw . "%'")
            ->queryAll();
    }
}

<?php
// M-P2 CodeIgniter：CI3 $this->input->post（Source）+ $this->db->query（Sink）
class Welcome extends CI_Controller
{
    public function search()
    {
        $kw = $this->input->post('kw');
        $q = $this->db->query("SELECT * FROM items WHERE name = '" . $kw . "'");
        return $q->result();
    }
}

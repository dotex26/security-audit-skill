User.where("name = #{params[:n]}")
User.where("name = ?", params[:n])
